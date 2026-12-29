package normalize

import (
	"os"
	"testing"
)

func TestSensorNamesUsePinnedRegistryVariants(t *testing.T) {
	r, err := New(os.DirFS("../../specs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range []map[string]string{x509Signatures, joseSignatures, joseKeyManagement, joseEncryption, tlsCiphers} {
		for wire, name := range names {
			if name == "" { // JOSE direct encryption supplies no key management algorithm.
				continue
			}
			algorithm, ok := r.Resolve(name)
			if name == "RSAES-PKCS1" {
				if !ok || algorithm.Name != "RSA-PKCS1-1.5" || algorithm.AlgorithmFamily != name || algorithm.Primitive != "pke" {
					t.Errorf("%q did not resolve to the RSA encryption variant", wire)
				}
				continue
			}
			if !ok || algorithm.Name != name || algorithm.Primitive == "" {
				t.Errorf("%q maps to unbound registry name %q", wire, name)
			}
		}
	}
	for field, names := range sshNames {
		for wire, name := range names {
			if algorithm, ok := r.ResolveSSHOffer(field, wire); !ok || algorithm.Name != name || algorithm.Primitive == "" {
				t.Errorf("%s %q maps to unbound registry name %q", field, wire, name)
			}
		}
	}
	for raw, name := range map[string]string{
		"X25519": "x25519", "X25519MLKEM768": HybridX25519MLKEM768,
		"SecP256r1MLKEM768": HybridP256MLKEM768, "SecP384r1MLKEM1024": HybridP384MLKEM1024,
		"MLKEM1024": "ML-KEM-1024",
		"CurveP256": "ECDH-nist/P-256", "CurveP384": "ECDH-nist/P-384", "CurveP521": "ECDH-nist/P-521",
	} {
		if a, ok := r.ResolveGroup(raw); !ok || a.Name != name || a.Primitive == "" {
			t.Errorf("unexpected group binding for %q: %+v", raw, a)
		}
	}
}

func TestSensorWireIdentifierDecoys(t *testing.T) {
	r, err := New(os.DirFS("../../specs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"3des-cbc", "arcfour128", "arcfour256"} {
		if _, ok := r.ResolveSSHOffer("kex", raw); ok {
			t.Errorf("SSH cipher %q accepted as KEX", raw)
		}
		if _, ok := r.ResolveSSHOffer("cipher", raw+" in a comment"); ok {
			t.Errorf("SSH cipher substring %q matched", raw)
		}
	}
	for _, raw := range []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"} {
		if _, ok := r.ResolveTLSCipher("log: " + raw); ok {
			t.Errorf("TLS cipher substring %q matched", raw)
		}
	}
	if _, ok := r.ResolveX509Signature("MD5-RSA in a log"); ok {
		t.Error("MD5-RSA signature substring matched")
	}

	if _, ok := r.ResolveSSHOffer("cipher", "curve25519-sha256"); ok {
		t.Error("SSH KEX value matched in the cipher field")
	}
	if _, ok := r.ResolveSSHOffer("kex", "sntrup761x25519-sha512"); ok {
		t.Error("unregistered SSH hybrid was cast as a different algorithm")
	}
	if _, ok := r.ResolveSSHOffer("kex", "not diffie-hellman-group14-sha256"); ok {
		t.Error("SSH substring matched")
	}
	if _, ok := r.ResolveX509Signature("SHA256-RSA in a log"); ok {
		t.Error("X.509 signature substring matched")
	}
	if _, ok := r.ResolveTLSCipher("TLS_AES_128_GCM_SHA256\n"); ok {
		t.Error("non-exact TLS cipher matched")
	}
	for _, raw := range []string{"X25519MLKEM768Draft00", "SecP256r1MLKEM768 decoy", "SecP384r1MLKEM1024 decoy", "MLKEM1024 decoy"} {
		if _, ok := r.ResolveGroup(raw); ok {
			t.Errorf("unrecognized TLS group matched: %s", raw)
		}
	}
	if _, ok := r.ResolveJOSE("HS256", "A256GCM"); ok {
		t.Error("JWS algorithm matched as JWE key management")
	}
	if _, ok := r.ResolveJOSE("dir", "xA256GCM"); ok {
		t.Error("JWE encryption substring matched")
	}
}
