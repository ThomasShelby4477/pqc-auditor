package contracts

import "time"

// EvidenceSource identifies which discovery surface produced an observation.
type EvidenceSource string

const (
	SourceStaticAST    EvidenceSource = "static_ast"
	SourceArtifactCert EvidenceSource = "artifact_cert"
	SourceNetworkTLS   EvidenceSource = "network_tls"
	SourceNetworkSSH   EvidenceSource = "network_ssh"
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
	// Advertised in a protocol offer, without evidence of negotiation.
	StateAdvertised VerificationState = "ADVERTISED"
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
	Type string `json:"type"` // relationship role, e.g. publicKey or algorithm
	Ref  string `json:"ref"`  // target bom-ref
}

// CanonicalCrypto holds normalized fields matching the CycloneDX 1.7 Cryptography Registry.
type CanonicalCrypto struct {
	Name                     string `json:"name"`
	AlgorithmFamily          string `json:"algorithmFamily,omitempty"`
	Primitive                string `json:"primitive,omitempty"` // kem, signature, key-agree, ae, block-cipher, hash, kdf, key-wrap
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string `json:"ellipticCurve,omitempty"` // Never use deprecated 1.6 `curve`
	Mode                     string `json:"mode,omitempty"`
	Padding                  string `json:"padding,omitempty"`
	OID                      string `json:"oid,omitempty"`
	ClassicalSecurityLevel   *int   `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"` // nil = unknown; 0 = no NIST category met
	ParameterUnresolved      bool   `json:"parameterUnresolved,omitempty"`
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
	ID             string               `json:"id"`
	Source         EvidenceSource       `json:"source"`
	AssetType      AssetType            `json:"assetType"`
	RawIdentifier  string               `json:"rawIdentifier"` // pre-normalization value (e.g., "prime256v1")
	Canonical      CanonicalCrypto      `json:"canonical"`
	Location       SourceLocation       `json:"location"`
	Agility        AgilitySignal        `json:"agility"`
	Confidence     float64              `json:"confidence"` // 0.0 to 1.0
	InvocationHits uint64               `json:"invocationHits,omitempty"`
	Metadata       map[string]any       `json:"metadata,omitempty"` // extensible sensor-specific metadata (never secrets)
	ObservedAt     time.Time            `json:"observedAt"`
	Certificate    *CertificateEvidence `json:"certificate,omitempty"`
	TLS            *TLSEvidence         `json:"tls,omitempty"`
	SSH            *SSHOfferEvidence    `json:"ssh,omitempty"`
	JOSE           *JOSEHeaderEvidence  `json:"jose,omitempty"`
}

// CertificateEvidence contains public X.509 metadata. Issuer IDs reference
// other certificate observations from the same scan or probe.
type CertificateEvidence struct {
	FingerprintSHA256    string    `json:"fingerprintSha256"`
	Subject              string    `json:"subject,omitempty"`
	Issuer               string    `json:"issuer,omitempty"`
	PublicKeyType        string    `json:"publicKeyType"`
	PublicKeyBits        int       `json:"publicKeyBits,omitempty"`
	EllipticCurve        string    `json:"ellipticCurve,omitempty"`
	SignatureAlgorithm   string    `json:"signatureAlgorithm"`
	NotBefore            time.Time `json:"notBefore"`
	NotAfter             time.Time `json:"notAfter"`
	IsCA                 bool      `json:"isCA"`
	IssuerCertificateIDs []string  `json:"issuerCertificateIds,omitempty"`
}

// TLSEvidence references certificates in leaf-first order. Verified paths
// may include a locally trusted certificate omitted from the peer's list.
type TLSEvidence struct {
	ServerName         string     `json:"serverName,omitempty"` // name used for TLS verification
	Version            string     `json:"version"`
	CipherSuite        string     `json:"cipherSuite"`
	KeyExchangeGroup   string     `json:"keyExchangeGroup,omitempty"`
	PeerCertificateIDs []string   `json:"peerCertificateIds"`
	VerifiedChainIDs   [][]string `json:"verifiedChainIds,omitempty"`
}

// SSHOfferEvidence preserves the server's advertised order and directions.
type SSHOfferEvidence struct {
	Version               string   `json:"version"`
	KeyExchanges          []string `json:"keyExchanges"`
	HostKeyAlgorithms     []string `json:"hostKeyAlgorithms"`
	CiphersClientToServer []string `json:"ciphersClientToServer"`
	CiphersServerToClient []string `json:"ciphersServerToClient"`
}

type JOSEHeaderEvidence struct {
	Format     string `json:"format"`
	Algorithm  string `json:"alg"`
	Encryption string `json:"enc,omitempty"`
	KeyIDHash  string `json:"kidSha256,omitempty"`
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
	RelatedAssets     []AssetLink         `json:"relatedAssets,omitempty"`
	ConstituentRefs   []string            `json:"constituentRefs,omitempty"`
	MaterialType      string              `json:"materialType,omitempty"`
}
