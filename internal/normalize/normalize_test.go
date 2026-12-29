package normalize

import (
	"os"
	"strings"
	"testing"
)

func TestResolveRegistryAliases(t *testing.T) {
	r, err := New(os.DirFS("../../specs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		input, primitive, name, family, resolvedPrimitive, curve, parameter, mode, padding string
		level                                                                              int // -1 represents absent quantum category.
		unresolved                                                                         bool
	}{
		{input: "prime256v1", name: "nist/P-256", curve: "nist/P-256", level: -1, unresolved: true},
		{input: "secp256r1", name: "nist/P-256", curve: "nist/P-256", level: -1, unresolved: true},
		{input: "nist/P-256", name: "nist/P-256", curve: "nist/P-256", level: -1, unresolved: true},
		{input: "P-256", name: "nist/P-256", curve: "nist/P-256", level: -1, unresolved: true},
		{input: "RSASSA-PKCS1", name: "RSA-PKCS1-1.5", family: "RSASSA-PKCS1", resolvedPrimitive: "signature", padding: "pkcs1v15", unresolved: true},
		{input: "RSAES-PKCS1", name: "RSA-PKCS1-1.5", family: "RSAES-PKCS1", resolvedPrimitive: "pke", padding: "pkcs1v15", unresolved: true},
		{input: "RSA-PKCS1", primitive: "signature", name: "RSA-PKCS1-1.5", family: "RSASSA-PKCS1", resolvedPrimitive: "signature", padding: "pkcs1v15", unresolved: true},
		{input: "RSA-PKCS1", primitive: "pke", name: "RSA-PKCS1-1.5", family: "RSAES-PKCS1", resolvedPrimitive: "pke", padding: "pkcs1v15", unresolved: true},
		{input: "OAEP", name: "RSA-OAEP", family: "RSAES-OAEP", resolvedPrimitive: "pke", padding: "oaep", unresolved: true},
		{input: "RSASSA-PSS", name: "RSA-PSS", family: "RSASSA-PSS", resolvedPrimitive: "signature", padding: "other", unresolved: true},
		{input: "ECDSA", name: "ECDSA", family: "ECDSA", resolvedPrimitive: "signature", unresolved: true},
		{input: "ECDSA-secp256r1", name: "ECDSA-nist/P-256", family: "ECDSA", resolvedPrimitive: "signature", curve: "nist/P-256", unresolved: true},
		{input: "ecdsa-PRIME256V1", name: "ECDSA-nist/P-256", family: "ECDSA", resolvedPrimitive: "signature", curve: "nist/P-256", unresolved: true},
		{input: "Ed25519", name: "Ed25519", family: "EdDSA", resolvedPrimitive: "signature", curve: "other/Ed25519"},
		{input: "Ed448", name: "Ed448", family: "EdDSA", resolvedPrimitive: "signature", curve: "other/Ed448"},
		{input: "X25519", name: "x25519", family: "ECDH", resolvedPrimitive: "key-agree", curve: "other/Curve25519"},
		{input: "ECDH-secp256r1", name: "ECDH-nist/P-256", family: "ECDH", resolvedPrimitive: "key-agree", curve: "nist/P-256"},
		{input: "DSA", name: "DSA", family: "DSA", resolvedPrimitive: "signature", unresolved: true},
		{input: "DH", name: "FFDH", family: "FFDH", resolvedPrimitive: "key-agree", unresolved: true},
		{input: " AES/GCM/NoPadding ", name: "AES-GCM", family: "AES", resolvedPrimitive: "ae", mode: "gcm", level: -1, unresolved: true},
		{input: "AES128-GCM", name: "AES-128-GCM", family: "AES", resolvedPrimitive: "ae", mode: "gcm", parameter: "128", level: -1},
		{input: "AES192-GCM", name: "AES-192-GCM", family: "AES", resolvedPrimitive: "ae", mode: "gcm", parameter: "192", level: -1},
		{input: "aes_256_gcm", name: "AES-256-GCM", family: "AES", resolvedPrimitive: "ae", mode: "gcm", parameter: "256", level: -1},
		{input: "SHA2", name: "SHA-2", family: "SHA-2", resolvedPrimitive: "hash", level: -1, unresolved: true},
		{input: "SHA-3", name: "SHA-3", family: "SHA-3", resolvedPrimitive: "hash", level: -1, unresolved: true},
		{input: "SHA224", name: "SHA-224", family: "SHA-2", resolvedPrimitive: "hash", parameter: "224", level: -1},
		{input: "SHA256", name: "SHA-256", family: "SHA-2", resolvedPrimitive: "hash", parameter: "256", level: -1},
		{input: "SHA384", name: "SHA-384", family: "SHA-2", resolvedPrimitive: "hash", parameter: "384", level: -1},
		{input: "SHA512", name: "SHA-512", family: "SHA-2", resolvedPrimitive: "hash", parameter: "512", level: -1},
		{input: "SHA512/224", name: "SHA-512/224", family: "SHA-2", resolvedPrimitive: "hash", parameter: "512/224", level: -1},
		{input: "SHA512/256", name: "SHA-512/256", family: "SHA-2", resolvedPrimitive: "hash", parameter: "512/256", level: -1},
		{input: "sha3_224", name: "SHA3-224", family: "SHA-3", resolvedPrimitive: "hash", parameter: "224", level: -1},
		{input: "sha3_256", name: "SHA3-256", family: "SHA-3", resolvedPrimitive: "hash", parameter: "256", level: -1},
		{input: "sha3_384", name: "SHA3-384", family: "SHA-3", resolvedPrimitive: "hash", parameter: "384", level: -1},
		{input: "sha3_512", name: "SHA3-512", family: "SHA-3", resolvedPrimitive: "hash", parameter: "512", level: -1},
		{input: "MLKEM512", name: "ML-KEM-512", family: "ML-KEM", resolvedPrimitive: "kem", parameter: "512", level: 1},
		{input: "MLKEM768", name: "ML-KEM-768", family: "ML-KEM", resolvedPrimitive: "kem", parameter: "768", level: 3},
		{input: "ML-KEM-1024", name: "ML-KEM-1024", family: "ML-KEM", resolvedPrimitive: "kem", parameter: "1024", level: 5},
		{input: "MLDSA44", name: "ML-DSA-44", family: "ML-DSA", resolvedPrimitive: "signature", parameter: "44", level: 2},
		{input: "MLDSA-65", name: "ML-DSA-65", family: "ML-DSA", resolvedPrimitive: "signature", parameter: "65", level: 3},
		{input: "ML-DSA-87", name: "ML-DSA-87", family: "ML-DSA", resolvedPrimitive: "signature", parameter: "87", level: 5},
		{input: "X25519-ML-KEM-768", name: HybridX25519MLKEM768, resolvedPrimitive: "kem", level: -1},
	} {
		t.Run(test.input+"/"+test.primitive, func(t *testing.T) {
			got, ok := r.ResolveWithPrimitive(test.input, test.primitive)
			if !ok {
				t.Fatalf("did not resolve %q", test.input)
			}
			if got.Name != test.name || got.AlgorithmFamily != test.family || got.Primitive != test.resolvedPrimitive ||
				got.EllipticCurve != test.curve || got.ParameterSetIdentifier != test.parameter || got.Mode != test.mode ||
				got.Padding != test.padding || got.ParameterUnresolved != test.unresolved {
				t.Errorf("unexpected resolution: %+v", got)
			}
			level := -1
			if got.NISTQuantumSecurityLevel != nil {
				level = *got.NISTQuantumSecurityLevel
			}
			if level != test.level {
				t.Errorf("quantum level %d, want %d", level, test.level)
			}
			for _, decoy := range []string{"// " + test.input, "log.Printf(" + test.input + ")", test.input + " documentation"} {
				if _, ok := r.ResolveWithPrimitive(decoy, test.primitive); ok {
					t.Errorf("decoy %q resolved", decoy)
				}
			}
		})
	}
	for _, decoy := range []string{
		"RSA-PKCS1", "RSA-PKCS1-1.5", "RSA-2048", "AES-512-GCM", "SHA3-128", "ML-KEM-764",
		"MLDSA66", "X25519MLKEM768Draft00", "ECDSA-secp999r1", "ECDSA-other/Curve25519",
		"ECDH-other/Ed25519", "nist/secp256r1", "ML-KEM-768",
	} {
		if _, ok := r.Resolve(decoy); ok {
			t.Errorf("invalid or ambiguous identifier %q resolved", decoy)
		}
	}
	if _, ok := r.ResolveWithPrimitive("RSA-OAEP", "signature"); ok {
		t.Error("conflicting primitive resolved")
	}
	first, _ := r.Resolve("ML-KEM-768")
	*first.NISTQuantumSecurityLevel = 0
	again, _ := r.Resolve("ML-KEM-768")
	if *again.NISTQuantumSecurityLevel != 3 {
		t.Error("caller changed resolver state")
	}
	curve, ok := r.ResolveCurve("prime256v1")
	if !ok || !strings.HasPrefix(curve, "nist/") || curve != "nist/P-256" {
		t.Errorf("unexpected curve %q", curve)
	}
}
