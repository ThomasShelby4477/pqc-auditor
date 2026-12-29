// Package testfixture supplies disposable certificates for sensor tests.
package testfixture

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

type Chain struct {
	Leaf         *x509.Certificate
	Intermediate *x509.Certificate
	Root         *x509.Certificate
	LeafKey      crypto.Signer
}

func NewChain(t testing.TB, rsa1024 bool) Chain {
	t.Helper()
	now := time.Now()
	template := func(serial int64, name string, ca bool) *x509.Certificate {
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			BasicConstraintsValid: true, IsCA: ca,
		}
		if ca {
			cert.KeyUsage = x509.KeyUsageCertSign
		} else {
			cert.KeyUsage = x509.KeyUsageDigitalSignature
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			cert.DNSNames = []string{"localhost"}
			cert.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		return cert
	}
	rootKey := ecKey(t, elliptic.P256())
	rootTemplate := template(1, "Loopback P-256 Root", true)
	root := issue(t, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	intermediateKey := ecKey(t, elliptic.P384())
	intermediate := issue(t, template(2, "Loopback P-384 Intermediate", true), root, intermediateKey.Public(), rootKey)
	var leafKey crypto.Signer
	if rsa1024 {
		key, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		leafKey = key
	} else {
		leafKey = ecKey(t, elliptic.P256())
	}
	leaf := issue(t, template(3, "localhost", false), intermediate, leafKey.Public(), intermediateKey)
	return Chain{Leaf: leaf, Intermediate: intermediate, Root: root, LeafKey: leafKey}
}

func (c Chain) TLS(includeRoot bool) tls.Certificate {
	chain := [][]byte{c.Leaf.Raw, c.Intermediate.Raw}
	if includeRoot {
		chain = append(chain, c.Root.Raw)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: c.LeafKey, Leaf: c.Leaf}
}

func ecKey(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issue(t testing.TB, template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
