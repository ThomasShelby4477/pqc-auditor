package contracts

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUnsupportedPlatform    = errors.New("runtime eBPF tracing requires Linux with BTF support")
	ErrInsufficientPrivileges = errors.New("insufficient privileges: CAP_BPF or root required")
	ErrSymbolNotFound         = errors.New("target cryptographic symbol not found in binary")
)

type StaticScanConfig struct {
	RootDir          string
	Languages        []string // e.g., ["go", "python", "java"]
	ExcludeGlobs     []string
	MaxFileSizeBytes int64
}

type StaticAnalyzer interface {
	Name() string
	SupportedLanguages() []string
	Scan(ctx context.Context, cfg StaticScanConfig) ([]CryptoObservation, error)
}

type ArtifactProber interface {
	Name() string
	ScanPath(ctx context.Context, rootPath string) ([]CryptoObservation, error)
}

type ArtifactScanOptions struct {
	MaxFileSizeBytes int64

	// Password supplies a per-file password. The scanner clears the returned
	// buffer after use. found distinguishes a missing password from an empty one.
	Password func(ctx context.Context, path string) (value []byte, found bool, err error)
}

type ConfigurableArtifactProber interface {
	ArtifactProber
	ScanPathWithOptions(ctx context.Context, rootPath string, opts ArtifactScanOptions) ([]CryptoObservation, error)
}

type NetworkProbeTarget struct {
	Address    string // host:port
	ServerName string // optional SNI override
	Protocol   string // "tls" | "ssh"
	Timeout    time.Duration
}

type NetworkProber interface {
	Name() string
	Probe(ctx context.Context, target NetworkProbeTarget) ([]CryptoObservation, error)
}

type RuntimeTraceConfig struct {
	TargetBinaryPath string        // path to OpenSSL .so or Go binary
	PID              int           // 0 = all matching processes
	Duration         time.Duration // bounded capture window
}

// RuntimeTracer attaches kernel uprobes and returns aggregated runtime observations.
// Non-Linux builds MUST compile cleanly with a stub returning ErrUnsupportedPlatform.
type RuntimeTracer interface {
	Name() string
	VerifyPrerequisites(cfg RuntimeTraceConfig) error
	Trace(ctx context.Context, cfg RuntimeTraceConfig) ([]CryptoObservation, error)
}
