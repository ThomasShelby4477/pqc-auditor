
package contracts

import "time"

// EvidenceSource identifies which discovery surface produced an observation.
type EvidenceSource string

const (
    SourceStaticAST    EvidenceSource = "static_ast"
    SourceArtifactCert EvidenceSource = "artifact_cert"
    SourceNetworkTLS   EvidenceSource = "network_tls"
    SourceEBPFUprobe   EvidenceSource = "ebpf_uprobe"
)

// AssetType aligns with CycloneDX 1.7 cryptoProperties.assetType.
type AssetType string

const (
    AssetAlgorithm             AssetType = "algorithm"
    AssetCertificate           AssetType = "certificate"
    AssetProtocol              AssetType = "protocol"
    AssetRelatedCryptoMaterial AssetType = "related-crypto-material"
)

// VerificationState resolves the "presence vs. usage" false-positive gap.
type VerificationState string

const (
    // Confirmed statically (or via artifact) AND observed executing at runtime.
    StateRuntimeConfirmed VerificationState = "RUNTIME_CONFIRMED"
    // Observed executing via eBPF/TLS but missed by static analysis (shadow/dynamic crypto).
    StateRuntimeShadow VerificationState = "RUNTIME_SHADOW"
    // Active call-site found in AST, not yet observed in a runtime trace.
    StateStaticUnverified VerificationState = "STATIC_UNVERIFIED"
    // Present only in dependency manifests or unused binary symbols (maps to CycloneDX `provides`).
    StateBundledUnused VerificationState = "BUNDLED_UNUSED"
)

// AgilitySignal captures how difficult an algorithm is to swap out.
type AgilitySignal string

const (
    AgilityHardcodedLiteral AgilitySignal = "hardcoded_literal"
    AgilityConfigDriven     AgilitySignal = "config_driven"
    AgilityNegotiated       AgilitySignal = "negotiated_runtime"
    AgilityUnknown          AgilitySignal = "unknown"
)

// AssetLink maps to CycloneDX 1.7 `relatedCryptographicAssets` entries.
type AssetLink struct {
    Type string `json:"type"` // algorithm | certificate | protocol | related-crypto-material
    Ref  string `json:"ref"`  // target bom-ref
}

// CanonicalCrypto holds normalized fields matching the CycloneDX 1.7 Cryptography Registry.
type CanonicalCrypto struct {
    Name                     string      `json:"name"`
    AlgorithmFamily          string      `json:"algorithmFamily,omitempty"`
    Primitive                string      `json:"primitive,omitempty"` // kem, signature, key-agree, ae, block-cipher, hash, kdf, key-wrap
    ParameterSetIdentifier   string      `json:"parameterSetIdentifier,omitempty"`
    EllipticCurve            string      `json:"ellipticCurve,omitempty"` // Never use deprecated 1.6 `curve`
    Mode                     string      `json:"mode,omitempty"`
    Padding                  string      `json:"padding,omitempty"`
    OID                      string      `json:"oid,omitempty"`
    ClassicalSecurityLevel   int         `json:"classicalSecurityLevel"`
    NISTQuantumSecurityLevel int         `json:"nistQuantumSecurityLevel"` // 0 = quantum-vulnerable; 1, 3, 5 = NIST PQC levels
    ParameterUnresolved      bool        `json:"parameterUnresolved,omitempty"`
    RelatedAssets            []AssetLink `json:"relatedCryptographicAssets,omitempty"`
}

// SourceLocation anchors provenance for CycloneDX 1.7 `citations` and SARIF locations.
type SourceLocation struct {
    FilePath   string `json:"filePath,omitempty"`
    StartLine  int    `json:"startLine,omitempty"`
    EndLine    int    `json:"endLine,omitempty"`
    Symbol     string `json:"symbol,omitempty"`     // AST call-site, function, or ELF symbol
    BinaryPath string `json:"binaryPath,omitempty"` // target binary or shared library path
    Endpoint   string `json:"endpoint,omitempty"`   // host:port for active TLS/SSH probes
    PID        int    `json:"pid,omitempty"`
}

// CryptoObservation is the atomic evidence record emitted by every sensor.
type CryptoObservation struct {
    ID             string          `json:"id"`
    Source         EvidenceSource  `json:"source"`
    AssetType      AssetType       `json:"assetType"`
    RawIdentifier  string          `json:"rawIdentifier"` // pre-normalization value (e.g., "prime256v1")
    Canonical      CanonicalCrypto `json:"canonical"`
    Location       SourceLocation  `json:"location"`
    Agility        AgilitySignal   `json:"agility"`
    Confidence     float64         `json:"confidence"` // 0.0 to 1.0
    InvocationHits uint64          `json:"invocationHits,omitempty"`
    Metadata       map[string]any  `json:"metadata,omitempty"` // extensible sensor-specific metadata (never secrets)
    ObservedAt     time.Time       `json:"observedAt"`
}

// CorrelatedAsset is the unified asset passed to PolicyEngine and emitters.
type CorrelatedAsset struct {
    BOMRef            string              `json:"bomRef"`
    AssetType         AssetType           `json:"assetType"`
    Canonical         CanonicalCrypto     `json:"canonical"`
    State             VerificationState   `json:"verificationState"`
    Agility           AgilitySignal       `json:"agility"`
    Observations      []CryptoObservation `json:"observations"`
    ParentComponentID string              `json:"parentComponentId"`
}
