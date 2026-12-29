package artifact

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/third_party/go-pkcs12"
	keystore "github.com/ThomasShelby4477/pqc-auditor/third_party/keystore-go"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func parseCertificates(data []byte) []*x509.Certificate {
	if len(data) == 0 {
		return nil
	}
	if data[0] == 0x30 {
		if certificates, err := x509.ParseCertificates(data); err == nil {
			return certificates
		}
	}
	var certificates []*x509.Certificate
	// Locate only certificate blocks so a PEM private key is never decoded.
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	for len(data) != 0 {
		start := bytes.Index(data, []byte(begin))
		if start < 0 {
			break
		}
		if start != 0 && data[start-1] != '\n' {
			data = data[start+len(begin):]
			continue
		}
		data = data[start:]
		stop := bytes.Index(data, []byte(end))
		if stop < 0 {
			break
		}
		if next := bytes.Index(data[len(begin):stop], []byte(begin)); next >= 0 {
			data = data[len(begin)+next:]
			continue
		}
		stop += len(end)
		lineEnd := bytes.IndexByte(data[stop:], '\n')
		if lineEnd < 0 {
			lineEnd = len(data) - stop
		}
		block, _ := pem.Decode(data[:stop+lineEnd])
		data = data[stop+lineEnd:]
		if block != nil && block.Type == "CERTIFICATE" && len(block.Headers) == 0 {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				certificates = append(certificates, cert)
				if len(certificates) > maxCertificates {
					break
				}
			}
		}
	}
	return certificates
}

func parseKeystore(ctx context.Context, path, format string, data []byte, options contracts.ArtifactScanOptions) ([]*x509.Certificate, ErrorCode) {
	var password []byte
	var supplied bool
	if options.Password != nil {
		value, found, err := options.Password(ctx, path)
		defer clear(value)
		if err != nil {
			return nil, PasswordSource
		}
		if found {
			password, supplied = value, true
		}
	}

	if format == "jks" {
		certificates, err := keystore.ReadCertificates(bytes.NewReader(data), password)
		if errors.Is(err, keystore.ErrInvalidDigest) {
			return nil, passwordError(supplied)
		}
		if err != nil {
			return nil, MalformedArtifact
		}
		var result []*x509.Certificate
		for _, certificate := range certificates {
			if !strings.EqualFold(certificate.Type, "X509") && !strings.EqualFold(certificate.Type, "X.509") {
				continue
			}
			cert, err := x509.ParseCertificate(certificate.Content)
			if err != nil {
				return nil, MalformedArtifact
			}
			result = append(result, cert)
		}
		return result, ""
	}

	certificates, err := pkcs12.DecodeCertificates(data, password)
	var unsupported pkcs12.NotImplementedError
	switch {
	case errors.Is(err, pkcs12.ErrIncorrectPassword), errors.Is(err, pkcs12.ErrDecryption):
		return nil, passwordError(supplied)
	case errors.Is(err, pkcs12.ErrWorkLimit):
		return nil, StoreWorkLimit
	case errors.As(err, &unsupported):
		return nil, UnsupportedStore
	case err != nil:
		return nil, MalformedArtifact
	default:
		return certificates, ""
	}
}

func passwordError(supplied bool) ErrorCode {
	if supplied {
		return PasswordRejected
	}
	return PasswordRequired
}
