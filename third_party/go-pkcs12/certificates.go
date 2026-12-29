package pkcs12

import (
	"crypto/x509"
	"errors"
)

// ErrWorkLimit indicates that an input requests excessive password derivation.
var ErrWorkLimit = errors.New("pkcs12: iteration count exceeds audit limits")

func checkAuditIterations(iterations int) error {
	if iterations < 1 || iterations > 2_000_000 {
		return ErrWorkLimit
	}
	return nil
}

// DecodeCertificates verifies the PFX and extracts X.509 certificate bags.
// It opens encrypted SafeContents containers as needed to locate certificate
// bags. It never parses or decrypts a private-key bag.
func DecodeCertificates(data, password []byte) ([]*x509.Certificate, error) {
	encoded, err := bmpStringZeroTerminated(string(password))
	if err != nil {
		return nil, err
	}
	defer clear(encoded)

	bags, _, err := readSafeContents(data, encoded, 1, 16, true)
	if err != nil {
		return nil, err
	}
	var certificates []*x509.Certificate
	for _, bag := range bags {
		der, err := decodeCertBag(bag.Value.Bytes)
		if err != nil {
			return nil, err
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}
