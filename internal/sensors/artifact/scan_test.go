package artifact_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/third_party/go-pkcs12"
	keystore "github.com/ThomasShelby4477/pqc-auditor/third_party/keystore-go"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/artifact"
	"github.com/ThomasShelby4477/pqc-auditor/internal/testfixture"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func scanner(t *testing.T) *artifact.Scanner {
	t.Helper()
	resolver, err := normalize.New(os.DirFS("../../../specs"))
	if err != nil {
		t.Fatal(err)
	}
	return artifact.New(resolver)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestScanCertificateArtifacts(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	chain := testfixture.NewChain(t, true)
	var bundle []byte
	bundle = append(bundle, []byte("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n")...)
	for _, cert := range []*x509.Certificate{chain.Leaf, chain.Intermediate, chain.Root} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	writeFile(t, filepath.Join(nested, "chain.pem"), bundle)
	writeFile(t, filepath.Join(dir, "leaf.der"), chain.Leaf.Raw)
	writeFile(t, filepath.Join(dir, "decoy.pem"), []byte("log: -----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nRSA-2048\n-----END CERTIFICATE-----"))
	writeFile(t, filepath.Join(dir, "decoy.der"), []byte{0x30, 0x03, 0x01, 0x03, 0x04})
	outside := filepath.Join(t.TempDir(), "outside.pem")
	writeFile(t, outside, bundle)
	if err := os.Symlink(outside, filepath.Join(dir, "linked.pem")); err != nil {
		t.Fatal(err)
	}

	observations, err := scanner(t).ScanPath(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*contracts.CertificateEvidence
	var rootID string
	for _, observation := range observations {
		if path := observation.Location.FilePath; strings.Contains(path, "decoy") || strings.Contains(path, "linked") {
			t.Fatalf("false positive from %q", path)
		}
		if cert := observation.Certificate; cert != nil {
			certs = append(certs, cert)
			if cert.Subject == chain.Root.Subject.String() {
				rootID = observation.ID
				if !cert.IsCA || cert.EllipticCurve != "nist/P-256" || len(cert.IssuerCertificateIDs) != 0 {
					t.Fatalf("unexpected root evidence: %+v", cert)
				}
			}
			if cert.Subject == chain.Leaf.Subject.String() && (cert.PublicKeyType != "RSA" || cert.PublicKeyBits != 1024 ||
				cert.SignatureAlgorithm != chain.Leaf.SignatureAlgorithm.String() ||
				!cert.NotBefore.Equal(chain.Leaf.NotBefore) || !cert.NotAfter.Equal(chain.Leaf.NotAfter)) {
				t.Fatalf("unexpected leaf evidence: %+v", cert)
			}
		}
	}
	if len(certs) != 4 || rootID == "" {
		t.Fatalf("expected PEM chain and DER leaf, found %+v", certs)
	}
	for _, cert := range certs {
		if cert.Subject == chain.Intermediate.Subject.String() && !slices.Equal(cert.IssuerCertificateIDs, []string{rootID}) {
			t.Fatalf("missing verified issuer link: %+v", cert)
		}
	}

	_, err = scanner(t).ScanPathWithOptions(context.Background(), dir, contracts.ArtifactScanOptions{MaxFileSizeBytes: 5})
	var sizeErr *artifact.ScanError
	if !errors.As(err, &sizeErr) || sizeErr.Code != artifact.FileTooLarge {
		t.Fatalf("expected structured size error, got %v", err)
	}
}

func TestProductionKeystores(t *testing.T) {
	chain := testfixture.NewChain(t, false)
	dir := t.TempDir()
	const pass = "store-password-canary"
	const keyPass = "entry-password-never-supplied"
	pfx, err := pkcs12.Modern.Encode(chain.LeafKey, chain.Leaf, []*x509.Certificate{chain.Intermediate, chain.Root}, pass)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := pkcs12.LegacyRC2.Encode(chain.LeafKey, chain.Leaf, []*x509.Certificate{chain.Intermediate, chain.Root}, pass)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "modern.p12"), pfx)
	writeFile(t, filepath.Join(dir, "legacy.pfx"), legacy)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(chain.LeafKey)
	if err != nil {
		t.Fatal(err)
	}
	store := keystore.New()
	entry := keystore.PrivateKeyEntry{CreationTime: time.Now(), PrivateKey: pkcs8}
	for _, cert := range []*x509.Certificate{chain.Leaf, chain.Intermediate, chain.Root} {
		entry.CertificateChain = append(entry.CertificateChain, keystore.Certificate{Type: "X.509", Content: cert.Raw})
	}
	if err := store.SetPrivateKeyEntry("private-alias-canary", entry, []byte(keyPass)); err != nil {
		t.Fatal(err)
	}
	var jks bytes.Buffer
	if err := store.Store(&jks, []byte(pass)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "production.jks"), jks.Bytes())

	for _, test := range []struct {
		name string
		pass string
		code artifact.ErrorCode
	}{
		{"valid", pass, ""}, {"missing", "", artifact.PasswordRequired},
		{"wrong", "wrong-password-canary", artifact.PasswordRejected},
	} {
		t.Run(test.name, func(t *testing.T) {
			var supplied [][]byte
			options := contracts.ArtifactScanOptions{}
			if test.pass != "" {
				options.Password = func(context.Context, string) ([]byte, bool, error) {
					value := []byte(test.pass)
					supplied = append(supplied, value)
					return value, true, nil
				}
			}
			records, err := scanner(t).ScanPathWithOptions(context.Background(), dir, options)
			if test.code != "" {
				var scanErr *artifact.ScanError
				if !errors.As(err, &scanErr) || scanErr.Code != test.code || len(records) != 0 {
					t.Fatalf("expected %v and zero records, got %v and %d", test.code, err, len(records))
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				counts := make(map[string]int)
				for _, record := range records {
					if record.Certificate != nil {
						counts[filepath.Base(record.Location.FilePath)]++
					}
				}
				if len(counts) != 3 || counts["modern.p12"] != 3 || counts["legacy.pfx"] != 3 || counts["production.jks"] != 3 {
					t.Fatalf("missing production chains: %v", counts)
				}
			}
			for _, buffer := range supplied {
				if !bytes.Equal(buffer, make([]byte, len(buffer))) {
					t.Fatal("password buffer was retained")
				}
			}
			serialized, marshalErr := json.Marshal(records)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			for _, marker := range []string{pass, keyPass, "wrong-password-canary", "private-alias-canary", base64.StdEncoding.EncodeToString(pkcs8)} {
				if strings.Contains(string(serialized), marker) || err != nil && strings.Contains(err.Error(), marker) {
					t.Fatal("keystore secret entered output")
				}
			}
		})
	}

	for _, name := range []string{"fake.jks", "fake.pfx"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			writeFile(t, path, []byte("not a real store with sensitive diagnostic data"))
			records, err := scanner(t).ScanPath(context.Background(), path)
			var scanErr *artifact.ScanError
			if !errors.As(err, &scanErr) || scanErr.Code != artifact.MalformedArtifact || len(records) != 0 ||
				strings.Contains(err.Error(), "sensitive diagnostic data") {
				t.Fatalf("malformed store was not rejected safely: %v", err)
			}
		})
	}
}

func TestJOSEHeaderOnly(t *testing.T) {
	dir := t.TempDir()
	encode := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	const kid = "secret-key-id-canary"
	header := encode(`{"typ":"JWT","alg":"HS256","kid":"` + kid + `"}`)
	token := header + "." + encode(`{"password":"payload-canary"}`) + "." + encode(strings.Repeat("s", 32))
	jwe := encode(`{"alg":"dir","enc":"A256GCM","kid":"other-id"}`) + ".." + encode(strings.Repeat("i", 12)) + "." + encode("ciphertext-canary") + "." + encode(strings.Repeat("t", 16))
	writeFile(t, filepath.Join(dir, "valid.jwt"), []byte(token))
	writeFile(t, filepath.Join(dir, "valid.jwe"), []byte(jwe))
	config, _ := json.Marshal(map[string]any{"login": map[string]string{"token": token}, "description": jwe})
	writeFile(t, filepath.Join(dir, "config.json"), config)
	writeFile(t, filepath.Join(dir, "flat.json"), []byte(`{"payload":"cA","protected":"`+header+`","signature":"`+encode(strings.Repeat("s", 32))+`"}`))
	writeFile(t, filepath.Join(dir, "base64.jwt"), []byte(encode("not a JWT")))
	writeFile(t, filepath.Join(dir, "log.json"), []byte(`{"message":"`+token+`"}`))
	writeFile(t, filepath.Join(dir, "duplicate.jwt"), []byte(encode(`{"alg":"HS256","alg":"HS256"}`)+".cA.cw"))
	writeFile(t, filepath.Join(dir, "fake.jwt"), []byte(encode(`{"alg":"RSA-2048"}`)+".cA.cw"))

	records, err := scanner(t).ScanPath(context.Background(), dir)
	if err != nil || len(records) != 4 {
		t.Fatalf("expected four JOSE observations, got %d, %v", len(records), err)
	}
	digest := sha256.Sum256([]byte(kid))
	for _, record := range records {
		if record.JOSE == nil || record.Source != contracts.SourceArtifactCert {
			t.Fatalf("invalid JOSE evidence: %+v", record)
		}
		if record.JOSE.Format == "JWS" && (record.Canonical.Name != "HMAC-SHA-256" || record.JOSE.KeyIDHash != hex.EncodeToString(digest[:])) {
			t.Fatalf("unexpected JWS metadata: %+v", record.JOSE)
		}
		if record.JOSE.Format == "JWE" && (record.Canonical.Name != "AES-256-GCM" || record.JOSE.Encryption != "A256GCM") {
			t.Fatalf("unexpected JWE metadata: %+v", record.JOSE)
		}
	}
	raw, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{kid, token, jwe, "payload-canary", "ciphertext-canary", "other-id"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("JOSE secret entered output")
		}
	}
}
