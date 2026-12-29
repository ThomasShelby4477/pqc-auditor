package normalize

import "github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"

// ResolveGroup maps the named groups reported by TLS to registry variants.
func (r *Resolver) ResolveGroup(name string) (contracts.CanonicalCrypto, bool) {
	switch name {
	case "X25519", HybridX25519MLKEM768, HybridP256MLKEM768, HybridP384MLKEM1024, "MLKEM1024":
		return r.Resolve(name)
	case "CurveP256":
		return r.Resolve("ECDH-nist/P-256")
	case "CurveP384":
		return r.Resolve("ECDH-nist/P-384")
	case "CurveP521":
		return r.Resolve("ECDH-nist/P-521")
	default:
		return contracts.CanonicalCrypto{}, false
	}
}

const (
	HybridP256MLKEM768  = "SecP256r1MLKEM768"
	HybridP384MLKEM1024 = "SecP384r1MLKEM1024"
)

// HybridConstituents returns the registry names for the components of a known hybrid group.
func HybridConstituents(name string) ([2]string, bool) {
	switch name {
	case HybridX25519MLKEM768:
		return [2]string{"x25519", "ML-KEM-768"}, true
	case HybridP256MLKEM768:
		return [2]string{"ECDH-nist/P-256", "ML-KEM-768"}, true
	case HybridP384MLKEM1024:
		return [2]string{"ECDH-nist/P-384", "ML-KEM-1024"}, true
	}
	return [2]string{}, false
}

var x509Signatures = map[string]string{
	"MD5-RSA":  "RSA-PKCS1-1.5-MD5",
	"SHA1-RSA": "RSA-PKCS1-1.5-SHA-1", "SHA256-RSA": "RSA-PKCS1-1.5-SHA-256",
	"SHA384-RSA": "RSA-PKCS1-1.5-SHA-384", "SHA512-RSA": "RSA-PKCS1-1.5-SHA-512",
	"SHA256-RSAPSS": "RSA-PSS-SHA-256", "SHA384-RSAPSS": "RSA-PSS-SHA-384", "SHA512-RSAPSS": "RSA-PSS-SHA-512",
	"ECDSA-SHA1": "ECDSA-SHA-1", "ECDSA-SHA256": "ECDSA-SHA-256",
	"ECDSA-SHA384": "ECDSA-SHA-384", "ECDSA-SHA512": "ECDSA-SHA-512",
	"DSA-SHA1": "DSA-SHA-1", "DSA-SHA256": "DSA-SHA-256", "Ed25519": "Ed25519",
}

func (r *Resolver) ResolveX509Signature(name string) (contracts.CanonicalCrypto, bool) {
	return r.Resolve(x509Signatures[name])
}

var joseSignatures = map[string]string{
	"HS256": "HMAC-SHA-256", "HS384": "HMAC-SHA-384", "HS512": "HMAC-SHA-512",
	"RS256": "RSA-PKCS1-1.5-SHA-256", "RS384": "RSA-PKCS1-1.5-SHA-384", "RS512": "RSA-PKCS1-1.5-SHA-512",
	"PS256": "RSA-PSS-SHA-256", "PS384": "RSA-PSS-SHA-384", "PS512": "RSA-PSS-SHA-512",
	"ES256": "ECDSA-nist/P-256-SHA-256", "ES384": "ECDSA-nist/P-384-SHA-384", "ES512": "ECDSA-nist/P-521-SHA-512",
	"EdDSA":   "EdDSA",
	"Ed25519": "Ed25519", "Ed448": "Ed448",
}

var joseKeyManagement = map[string]string{
	"dir": "", "RSA1_5": "RSAES-PKCS1", "RSA-OAEP": "RSA-OAEP-SHA-1", "RSA-OAEP-256": "RSA-OAEP-SHA-256",
	"A128KW": "AES-128-KW", "A192KW": "AES-192-KW", "A256KW": "AES-256-KW",
	"A128GCMKW": "AES-128-GCM", "A192GCMKW": "AES-192-GCM", "A256GCMKW": "AES-256-GCM",
	"ECDH-ES": "ECDH", "ECDH-ES+A128KW": "ECDH", "ECDH-ES+A192KW": "ECDH", "ECDH-ES+A256KW": "ECDH",
	"PBES2-HS256+A128KW": "PBKDF2", "PBES2-HS384+A192KW": "PBKDF2", "PBES2-HS512+A256KW": "PBKDF2",
}

var joseEncryption = map[string]string{
	"A128GCM": "AES-128-GCM", "A192GCM": "AES-192-GCM", "A256GCM": "AES-256-GCM",
	"A128CBC-HS256": "AES-128-CBC", "A192CBC-HS384": "AES-192-CBC", "A256CBC-HS512": "AES-256-CBC",
}

// ResolveJOSE recognizes complete JOSE header values before they can enter evidence.
func (r *Resolver) ResolveJOSE(alg, enc string) ([]contracts.CanonicalCrypto, bool) {
	if enc == "" {
		a, ok := r.Resolve(joseSignatures[alg])
		return []contracts.CanonicalCrypto{a}, ok
	}
	keyManagement, known := joseKeyManagement[alg]
	contentCipher, ok := r.Resolve(joseEncryption[enc])
	if !known || !ok {
		return nil, false
	}
	var algorithms []contracts.CanonicalCrypto
	if a, ok := r.Resolve(keyManagement); ok {
		algorithms = append(algorithms, a)
	}
	return append(algorithms, contentCipher), true
}

// ResolveSSHOffer resolves identifiers only in their actual KEXINIT field.
func (r *Resolver) ResolveSSHOffer(field, name string) (contracts.CanonicalCrypto, bool) {
	return r.Resolve(sshNames[field][name])
}

var sshNames = map[string]map[string]string{
	"kex": {
		"mlkem768x25519-sha256": HybridX25519MLKEM768,
		"curve25519-sha256":     "x25519", "curve25519-sha256@libssh.org": "x25519",
		"ecdh-sha2-nistp256": "ECDH-nist/P-256", "ecdh-sha2-nistp384": "ECDH-nist/P-384", "ecdh-sha2-nistp521": "ECDH-nist/P-521",
		"diffie-hellman-group1-sha1": "FFDHE-group1", "diffie-hellman-group14-sha1": "FFDHE-group14",
		"diffie-hellman-group14-sha256": "FFDHE-group14", "diffie-hellman-group15-sha512": "FFDHE-group15",
		"diffie-hellman-group16-sha512": "FFDHE-group16", "diffie-hellman-group17-sha512": "FFDHE-group17",
		"diffie-hellman-group18-sha512": "FFDHE-group18", "diffie-hellman-group-exchange-sha256": "FFDH",
		"diffie-hellman-group-exchange-sha1": "FFDH",
	},
	"hostKey": {
		"ssh-ed25519": "Ed25519", "ssh-rsa": "RSA-PKCS1-1.5-SHA-1",
		"rsa-sha2-256": "RSA-PKCS1-1.5-SHA-256", "rsa-sha2-512": "RSA-PKCS1-1.5-SHA-512",
		"ecdsa-sha2-nistp256": "ECDSA-nist/P-256-SHA-256", "ecdsa-sha2-nistp384": "ECDSA-nist/P-384-SHA-384",
		"ecdsa-sha2-nistp521": "ECDSA-nist/P-521-SHA-512", "ssh-dss": "DSA-SHA-1",
	},
	"cipher": {
		"aes128-ctr": "AES-128-CTR", "aes192-ctr": "AES-192-CTR", "aes256-ctr": "AES-256-CTR",
		"aes128-cbc": "AES-128-CBC", "aes192-cbc": "AES-192-CBC", "aes256-cbc": "AES-256-CBC",
		"aes128-gcm@openssh.com": "AES-128-GCM", "aes256-gcm@openssh.com": "AES-256-GCM",
		"chacha20-poly1305@openssh.com": "ChaCha20-Poly1305",
		"3des-cbc":                      "3DES-CBC", "arcfour128": "RC4-128", "arcfour256": "RC4-256",
	},
}

var tlsCiphers = map[string]string{
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA": "3DES-CBC", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": "3DES-CBC",
	"TLS_RSA_WITH_RC4_128_SHA": "RC4-128", "TLS_ECDHE_RSA_WITH_RC4_128_SHA": "RC4-128",
	"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA": "RC4-128",
	"TLS_AES_128_GCM_SHA256":           "AES-128-GCM", "TLS_AES_256_GCM_SHA384": "AES-256-GCM",
	"TLS_CHACHA20_POLY1305_SHA256":          "ChaCha20-Poly1305",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "AES-128-GCM", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "AES-256-GCM",
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "AES-128-GCM", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "AES-256-GCM",
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":   "ChaCha20-Poly1305",
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "ChaCha20-Poly1305",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":            "AES-128-CBC", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": "AES-256-CBC",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": "AES-128-CBC",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":  "AES-128-CBC", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": "AES-256-CBC",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": "AES-128-CBC",
	"TLS_RSA_WITH_AES_128_GCM_SHA256":         "AES-128-GCM", "TLS_RSA_WITH_AES_256_GCM_SHA384": "AES-256-GCM",
	"TLS_RSA_WITH_AES_128_CBC_SHA": "AES-128-CBC", "TLS_RSA_WITH_AES_256_CBC_SHA": "AES-256-CBC",
	"TLS_RSA_WITH_AES_128_CBC_SHA256": "AES-128-CBC",
}

func (r *Resolver) ResolveTLSCipher(name string) (contracts.CanonicalCrypto, bool) {
	return r.Resolve(tlsCiphers[name])
}
