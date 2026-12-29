// Package emit serializes correlated crypto evidence into audit artifacts.
package emit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/cdxschema"
	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const targetRef = "pqc-auditor:target"
const sensorPrefix = "pqc-auditor:sensor:"

type CycloneDX17 struct {
	schema      *cdxschema.Validator
	ToolVersion string
}

var _ contracts.CBOMEmitter = (*CycloneDX17)(nil)

func NewCycloneDX17(specs fs.FS) (*CycloneDX17, error) {
	schema, err := cdxschema.Load(specs)
	if err != nil {
		return nil, err
	}
	return &CycloneDX17{schema: schema}, nil
}

type bom struct {
	Schema       string       `json:"$schema"`
	Format       string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components,omitempty"`
	Dependencies []dependency `json:"dependencies"`
	Citations    []citation   `json:"citations,omitempty"`
}

type metadata struct {
	Component component `json:"component"`
	Tools     *tools    `json:"tools,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type       string            `json:"type"`
	Ref        string            `json:"bom-ref,omitempty"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	Crypto     *cryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence   *evidence         `json:"evidence,omitempty"`
	Properties []property        `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProperties struct {
	Type        contracts.AssetType    `json:"assetType"`
	OID         string                 `json:"oid,omitempty"`
	Algorithm   *algorithmProperties   `json:"algorithmProperties,omitempty"`
	Certificate *certificateProperties `json:"certificateProperties,omitempty"`
	Protocol    *protocolProperties    `json:"protocolProperties,omitempty"`
	Material    *materialProperties    `json:"relatedCryptoMaterialProperties,omitempty"`
}

type algorithmProperties struct {
	Family    string `json:"algorithmFamily,omitempty"`
	Primitive string `json:"primitive,omitempty"`
	Parameter string `json:"parameterSetIdentifier,omitempty"`
	Curve     string `json:"ellipticCurve,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Padding   string `json:"padding,omitempty"`
	Classical *int   `json:"classicalSecurityLevel,omitempty"`
	Quantum   *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type materialProperties struct {
	Type    string                `json:"type,omitempty"`
	Related []contracts.AssetLink `json:"relatedCryptographicAssets,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	Provides  []string `json:"provides,omitempty"`
}

type citation struct {
	Pointers     []string `json:"pointers"`
	Timestamp    string   `json:"timestamp"`
	AttributedTo string   `json:"attributedTo"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

// Emit builds and validates the complete document before writing any bytes.
func (e *CycloneDX17) Emit(ctx context.Context, assets []contracts.CorrelatedAsset, _ []contracts.PolicyFinding, opts contracts.EmitOptions, w io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.schema == nil {
		return errors.New("CycloneDX 1.7 emitter requires pinned schemas")
	}
	document, err := buildBOM(ctx, assets, opts)
	if err != nil {
		return err
	}
	if e.ToolVersion != "" {
		if document.Metadata.Tools == nil {
			document.Metadata.Tools = &tools{}
		}
		document.Metadata.Tools.Components = append(document.Metadata.Tools.Components, component{
			Type: "application", Name: "pqc-audit", Version: e.ToolVersion,
		})
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	if err := e.Validate(data); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// Validate checks a serialized BOM using the pinned local schema graph.
func (e *CycloneDX17) Validate(data []byte) error {
	if e.schema == nil {
		return errors.New("CycloneDX 1.7 emitter requires pinned schemas")
	}
	return e.schema.ValidateBOM(data)
}

func buildBOM(ctx context.Context, assets []contracts.CorrelatedAsset, opts contracts.EmitOptions) (bom, error) {
	if strings.TrimSpace(opts.TargetName) == "" {
		return bom{}, errors.New("target name is required")
	}
	document := bom{
		Schema: "http://cyclonedx.org/schema/bom-1.7.schema.json", Format: "CycloneDX", SpecVersion: "1.7", Version: 1,
		Metadata: metadata{Component: component{Type: "application", Ref: targetRef, Name: opts.TargetName, Version: opts.TargetVersion}},
	}
	byRef := make(map[string]contracts.CorrelatedAsset, len(assets))
	certificateRefs := make(map[string]string)
	for _, asset := range assets {
		if !validRef(asset.BOMRef) || asset.BOMRef == targetRef {
			return bom{}, errors.New("invalid or reserved cryptographic asset BOM reference")
		}
		if _, used := byRef[asset.BOMRef]; used {
			return bom{}, errors.New("duplicate cryptographic asset BOM reference")
		}
		byRef[asset.BOMRef] = asset
		if asset.AssetType == contracts.AssetCertificate {
			for _, observation := range asset.Observations {
				if observation.ID == "" {
					continue
				}
				if previous := certificateRefs[observation.ID]; previous != "" && previous != asset.BOMRef {
					return bom{}, errors.New("certificate observation links to multiple assets")
				}
				certificateRefs[observation.ID] = asset.BOMRef
			}
		}
	}

	edges := map[string]*dependency{targetRef: {Ref: targetRef}}
	owners := make(map[string]component)
	for _, ref := range slices.Sorted(maps.Keys(byRef)) {
		if err := ctx.Err(); err != nil {
			return bom{}, err
		}
		asset := byRef[ref]
		c, err := cryptoComponent(asset, byRef, certificateRefs)
		if err != nil {
			return bom{}, err
		}
		document.Components = append(document.Components, c)
		edges[ref] = &dependency{Ref: ref, DependsOn: sortedUnique(asset.ConstituentRefs)}

		owner := asset.ParentComponentID
		if owner == "" {
			owner = targetRef
		}
		if !validRef(owner) {
			return bom{}, errors.New("invalid owner BOM reference")
		}
		if _, isAsset := byRef[owner]; isAsset {
			return bom{}, errors.New("owner BOM reference collides with a cryptographic asset")
		}
		edge, exists := edges[owner]
		if !exists {
			owners[owner] = component{Type: "library", Ref: owner, Name: owner}
			edge = &dependency{Ref: owner}
			edges[owner] = edge
		}
		switch asset.State {
		case contracts.StateBundledUnused, contracts.StateAdvertised:
			edge.Provides = append(edge.Provides, ref)
		case contracts.StateRuntimeConfirmed, contracts.StateRuntimeShadow, contracts.StateStaticUnverified:
			edge.DependsOn = append(edge.DependsOn, ref)
		default:
			return bom{}, errors.New("invalid crypto verification state")
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(owners)) {
		document.Components = append(document.Components, owners[ref])
	}
	for _, ref := range slices.Sorted(maps.Keys(edges)) {
		edge := edges[ref]
		edge.DependsOn = sortedUnique(edge.DependsOn)
		edge.Provides = sortedUnique(edge.Provides)
		document.Dependencies = append(document.Dependencies, *edge)
	}

	slices.SortFunc(document.Components, func(a, b component) int { return cmp.Compare(a.Ref, b.Ref) })
	sensors := make(map[string]component)
	for i := range document.Components {
		c := &document.Components[i]
		asset, ok := byRef[c.Ref]
		if !ok {
			continue
		}
		citations, err := attachEvidence(c, asset.Observations, i, sensors)
		if err != nil {
			return bom{}, err
		}
		document.Citations = append(document.Citations, citations...)
	}
	if len(sensors) != 0 {
		document.Metadata.Tools = &tools{}
		for _, ref := range slices.Sorted(maps.Keys(sensors)) {
			document.Metadata.Tools.Components = append(document.Metadata.Tools.Components, sensors[ref])
		}
	}
	return document, nil
}

func validRef(ref string) bool {
	return strings.TrimSpace(ref) != "" && !strings.HasPrefix(ref, sensorPrefix) && !strings.HasPrefix(ref, "urn:cdx:")
}

func sortedUnique(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

func cryptoComponent(asset contracts.CorrelatedAsset, byRef map[string]contracts.CorrelatedAsset, certificateRefs map[string]string) (component, error) {
	a := asset.Canonical
	c := component{
		Type: "cryptographic-asset", Ref: asset.BOMRef, Name: a.Name,
		Crypto: &cryptoProperties{Type: asset.AssetType, OID: a.OID},
	}
	if strings.TrimSpace(c.Name) == "" && asset.AssetType != contracts.AssetRelatedCryptoMaterial {
		return component{}, errors.New("cryptographic asset name is required")
	}
	if asset.MaterialType != "" && asset.AssetType != contracts.AssetRelatedCryptoMaterial {
		return component{}, errors.New("material type is only permitted for related crypto material")
	}
	if len(asset.ConstituentRefs) != 0 && asset.AssetType != contracts.AssetAlgorithm {
		return component{}, errors.New("constituent dependencies require an algorithm")
	}
	links, err := relatedLinks(asset, byRef)
	if err != nil {
		return component{}, err
	}
	switch asset.AssetType {
	case contracts.AssetAlgorithm:
		if len(links) != 0 {
			return component{}, errors.New("algorithm relationships require constituent dependency references")
		}
		if err := checkConstituents(asset, byRef); err != nil {
			return component{}, err
		}
		level := a.NISTQuantumSecurityLevel
		if normalize.IsClassicalAsymmetric(a.AlgorithmFamily) {
			zero := 0
			level = &zero
		}
		if _, hybrid := normalize.HybridConstituents(a.Name); hybrid {
			a.Primitive = "kem"
			a.AlgorithmFamily = ""
		}
		c.Crypto.Algorithm = &algorithmProperties{
			Family: a.AlgorithmFamily, Primitive: a.Primitive, Parameter: a.ParameterSetIdentifier,
			Curve: a.EllipticCurve, Mode: a.Mode, Padding: a.Padding, Classical: a.ClassicalSecurityLevel, Quantum: level,
		}
		if a.ParameterUnresolved {
			c.Properties = []property{{Name: "pqc-auditor:parameterUnresolved", Value: "true"}}
		}
	case contracts.AssetCertificate:
		if err := attachCertificate(&c, asset.Observations, links, certificateRefs); err != nil {
			return component{}, err
		}
	case contracts.AssetProtocol:
		if err := attachProtocol(&c, asset.Observations, links, certificateRefs); err != nil {
			return component{}, err
		}
	case contracts.AssetRelatedCryptoMaterial:
		c.Name = asset.MaterialType
		if c.Name == "" {
			c.Name = string(contracts.AssetRelatedCryptoMaterial)
		}
		c.Crypto.OID = ""
		c.Crypto.Material = &materialProperties{Type: asset.MaterialType, Related: links}
	default:
		return component{}, errors.New("invalid cryptographic asset type")
	}
	return c, nil
}

func relatedLinks(asset contracts.CorrelatedAsset, byRef map[string]contracts.CorrelatedAsset) ([]contracts.AssetLink, error) {
	links := slices.Clone(asset.RelatedAssets)
	for _, link := range links {
		if _, exists := byRef[link.Ref]; !exists || link.Ref == asset.BOMRef || strings.TrimSpace(link.Type) == "" {
			return nil, errors.New("invalid related cryptographic asset reference")
		}
	}
	slices.SortFunc(links, func(a, b contracts.AssetLink) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Ref, b.Ref))
	})
	return slices.Compact(links), nil
}

func checkConstituents(asset contracts.CorrelatedAsset, byRef map[string]contracts.CorrelatedAsset) error {
	names := make(map[string]bool)
	for _, ref := range asset.ConstituentRefs {
		referenced, exists := byRef[ref]
		if !exists || ref == asset.BOMRef || referenced.AssetType != contracts.AssetAlgorithm {
			return errors.New("invalid constituent algorithm reference")
		}
		names[referenced.Canonical.Name] = true
	}
	if parts, hybrid := normalize.HybridConstituents(asset.Canonical.Name); hybrid &&
		(len(sortedUnique(asset.ConstituentRefs)) != len(parts) || !names[parts[0]] || !names[parts[1]]) {
		if parts[0] == "x25519" {
			parts[0] = "X25519"
		}
		return fmt.Errorf("%s requires %s and %s constituent references", asset.Canonical.Name, parts[0], parts[1])
	}
	return nil
}

type observedAt struct {
	sensor, timestamp string
	location          occurrence
}

func attachEvidence(c *component, observations []contracts.CryptoObservation, index int, sensors map[string]component) ([]citation, error) {
	if len(observations) == 0 {
		return nil, errors.New("cryptographic asset requires sensor evidence")
	}
	records := make(map[observedAt]struct{})
	locations := make(map[occurrence]int)
	for _, observation := range observations {
		switch observation.Source {
		case contracts.SourceStaticAST, contracts.SourceArtifactCert, contracts.SourceNetworkTLS, contracts.SourceNetworkSSH, contracts.SourceEBPFUprobe:
		default:
			return nil, errors.New("invalid observation sensor")
		}
		if observation.ObservedAt.IsZero() {
			return nil, errors.New("observation timestamp is required for citation")
		}
		location, err := occurrenceFrom(observation.Location)
		if err != nil {
			return nil, err
		}
		if location != (occurrence{}) {
			locations[location] = 0
		}
		sensor := sensorPrefix + string(observation.Source)
		sensors[sensor] = component{Type: "application", Ref: sensor, Name: string(observation.Source)}
		records[observedAt{sensor, observation.ObservedAt.UTC().Format(time.RFC3339Nano), location}] = struct{}{}
	}

	if len(locations) > 0 {
		ordered := slices.Collect(maps.Keys(locations))
		slices.SortFunc(ordered, occurrenceOrder)
		c.Evidence = &evidence{Occurrences: ordered}
		for i, location := range ordered {
			locations[location] = i
		}
	}
	ordered := slices.Collect(maps.Keys(records))
	slices.SortFunc(ordered, func(a, b observedAt) int {
		return cmp.Or(cmp.Compare(a.sensor, b.sensor), cmp.Compare(a.timestamp, b.timestamp), occurrenceOrder(a.location, b.location))
	})

	componentPointer := "/components/" + strconv.Itoa(index)
	citations := make([]citation, 0, len(ordered))
	for _, record := range ordered {
		pointers := []string{componentPointer}
		if occurrenceIndex, ok := locations[record.location]; ok {
			pointers = append(pointers, componentPointer+"/evidence/occurrences/"+strconv.Itoa(occurrenceIndex))
		}
		citations = append(citations, citation{Pointers: pointers, Timestamp: record.timestamp, AttributedTo: record.sensor})
	}
	return citations, nil
}

func occurrenceFrom(loc contracts.SourceLocation) (occurrence, error) {
	location := cmp.Or(loc.FilePath, loc.BinaryPath, loc.Endpoint, loc.Symbol)
	if location == "" {
		if loc != (contracts.SourceLocation{}) {
			return occurrence{}, errors.New("observation line or PID requires a source location")
		}
		return occurrence{}, nil
	}
	if loc.StartLine < 0 || loc.EndLine < 0 || loc.PID < 0 {
		return occurrence{}, errors.New("invalid observation location metadata")
	}
	// CycloneDX provides one location string. The typed context retains each
	// original field even when an observation supplies several location kinds.
	data, err := json.Marshal(loc)
	if err != nil {
		return occurrence{}, err
	}
	return occurrence{Location: location, Line: loc.StartLine, Symbol: loc.Symbol, AdditionalContext: string(data)}, nil
}

func occurrenceOrder(a, b occurrence) int {
	return cmp.Or(
		cmp.Compare(a.Location, b.Location), cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Symbol, b.Symbol), cmp.Compare(a.AdditionalContext, b.AdditionalContext),
	)
}
