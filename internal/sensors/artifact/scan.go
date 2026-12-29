// Package artifact inventories public cryptographic metadata in local files.
package artifact

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const (
	DefaultMaxFileSize = 8 << 20
	maxFileSize        = 64 << 20
	maxCertificates    = 512
)

type Scanner struct {
	resolver *normalize.Resolver
}

var _ contracts.ConfigurableArtifactProber = (*Scanner)(nil)

func New(resolver *normalize.Resolver) *Scanner { return &Scanner{resolver: resolver} }
func (*Scanner) Name() string                   { return string(contracts.SourceArtifactCert) }

type ErrorCode string

const (
	FileTooLarge        ErrorCode = "file_too_large"
	ReadFailed          ErrorCode = "read_failed"
	MalformedArtifact   ErrorCode = "malformed_artifact"
	PasswordRequired    ErrorCode = "password_required"
	PasswordRejected    ErrorCode = "password_rejected_or_integrity_failed"
	PasswordSource      ErrorCode = "password_source_failed"
	UnsupportedStore    ErrorCode = "unsupported_keystore"
	StoreWorkLimit      ErrorCode = "keystore_work_limit"
	TooManyCertificates ErrorCode = "too_many_certificates"
)

// ScanError intentionally excludes parser errors and credential provider errors.
type ScanError struct {
	Path   string
	Format string
	Code   ErrorCode
}

func (e *ScanError) Error() string {
	return fmt.Sprintf("%s (%s): %s", e.Path, e.Format, e.Code)
}

func (s *Scanner) ScanPath(ctx context.Context, path string) ([]contracts.CryptoObservation, error) {
	return s.ScanPathWithOptions(ctx, path, contracts.ArtifactScanOptions{})
}

// ScanPathWithOptions keeps findings from readable artifacts when another file
// fails. Errors can be inspected through the joined error tree.
func (s *Scanner) ScanPathWithOptions(ctx context.Context, root string, options contracts.ArtifactScanOptions) ([]contracts.CryptoObservation, error) {
	if s.resolver == nil {
		return nil, errors.New("artifact scanner requires a registry resolver")
	}
	limit := options.MaxFileSizeBytes
	if limit < 0 || limit > maxFileSize {
		return nil, fmt.Errorf("artifact file size limit must be between 0 and %d bytes", maxFileSize)
	}
	if limit == 0 {
		limit = DefaultMaxFileSize
	}

	if root == "" {
		return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
	}
	clean, err := filepath.Abs(root)
	if err != nil {
		return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
	}
	parentPath, walkPath := filepath.Dir(clean), filepath.Base(clean)
	if clean == parentPath {
		walkPath = "."
	}
	// os.Root confines reads even if another process replaces a walked path.
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
	}
	defer parent.Close()
	info, err := parent.Lstat(walkPath)
	if err != nil {
		return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	scanRoot := parent
	locationBase := parentPath
	if info.IsDir() && walkPath != "." {
		scanRoot, err = parent.OpenRoot(walkPath)
		if err != nil {
			return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
		}
		defer scanRoot.Close()
		opened, err := scanRoot.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			return nil, &ScanError{Path: root, Format: "filesystem", Code: ReadFailed}
		}
		walkPath, locationBase = ".", clean
	}

	var result []contracts.CryptoObservation
	var issues []error
	now := time.Now()
	err = fs.WalkDir(scanRoot.FS(), walkPath, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		location := filepath.Join(locationBase, path)
		if walkErr != nil {
			issues = append(issues, &ScanError{Path: location, Format: "filesystem", Code: ReadFailed})
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		format := formatFor(path)
		if format == "" {
			return nil
		}
		records, err := s.scanFile(ctx, scanRoot, path, location, format, limit, now, options)
		result = append(result, records...)
		if err != nil {
			issues = append(issues, err)
		}
		return nil
	})
	return result, errors.Join(append(issues, err)...)
}

func formatFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pem", ".crt", ".cer", ".der", ".cert":
		return "x509"
	case ".p12", ".pfx":
		return "pkcs12"
	case ".jks":
		return "jks"
	case ".jwt", ".jws", ".jwe":
		return "jose"
	case ".json":
		return "json"
	default:
		return ""
	}
}

func (s *Scanner) scanFile(ctx context.Context, root *os.Root, relative, path, format string, limit int64, now time.Time, options contracts.ArtifactScanOptions) ([]contracts.CryptoObservation, error) {
	issue := func(code ErrorCode) error { return &ScanError{Path: path, Format: format, Code: code} }
	data, code := readFile(root, relative, limit)
	if code != "" {
		return nil, issue(code)
	}
	defer clear(data)

	capture := evidence.Capture{Source: contracts.SourceArtifactCert, Location: contracts.SourceLocation{FilePath: path}, Agility: contracts.AgilityUnknown, Time: now}
	var certificates []*x509.Certificate
	switch format {
	case "x509":
		certificates = parseCertificates(data)
	case "pkcs12", "jks":
		certificates, code = parseKeystore(ctx, path, format, data, options)
		if code != "" {
			return nil, issue(code)
		}
	case "json", "jose":
		capture.Agility = contracts.AgilityConfigDriven
		return s.joseObservations(data, format, capture), nil
	}
	if len(certificates) > maxCertificates {
		return nil, issue(TooManyCertificates)
	}
	return capture.Certificates(s.resolver, certificates), nil
}

func readFile(root *os.Root, path string, limit int64) ([]byte, ErrorCode) {
	file, err := openRegular(root, path)
	if err != nil {
		return nil, ReadFailed
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ReadFailed
	}
	if info.Size() > limit {
		return nil, FileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(data)
		return nil, ReadFailed
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, FileTooLarge
	}
	return data, ""
}
