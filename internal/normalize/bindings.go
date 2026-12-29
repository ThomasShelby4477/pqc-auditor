package normalize

import "strings"

// Bind an explicit vocabulary to registry variants. The registry patterns are
// naming templates, so matching sensor identifiers uses concrete aliases.
type binding struct {
	name, family, pattern, primitive string
	parameter, curve, mode, padding  string
	quantum                          *int
	unresolved                       bool
	aliases                          []string
}

func bindings() []binding {
	zero := 0
	entries := []binding{
		{name: "RSA-PKCS1-1.5", family: "RSASSA-PKCS1", pattern: "RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]",
			padding: "pkcs1v15", quantum: &zero, unresolved: true, aliases: []string{"RSASSA-PKCS1", "RSASSA-PKCS1-v1_5", "RSA-PKCS1-SIGN"}},
		{name: "RSA-PKCS1-1.5", family: "RSAES-PKCS1", pattern: "RSA-PKCS1-1.5[-{keyLength}]",
			padding: "pkcs1v15", quantum: &zero, unresolved: true, aliases: []string{"RSAES-PKCS1", "RSAES-PKCS1-v1_5", "RSA-PKCS1-ENCRYPT"}},
		{name: "RSA-OAEP", family: "RSAES-OAEP", pattern: "RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]",
			padding: "oaep", quantum: &zero, unresolved: true, aliases: []string{"RSA-OAEP", "RSAES-OAEP", "OAEP"}},
		{name: "RSA-PSS", family: "RSASSA-PSS", pattern: "RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]",
			padding: "other", quantum: &zero, unresolved: true, aliases: []string{"RSA-PSS", "RSASSA-PSS", "PSS"}},
		{name: "ECDSA", family: "ECDSA", pattern: "ECDSA[-{ellipticCurve}][-{hashAlgorithm}]",
			quantum: &zero, unresolved: true, aliases: []string{"ECDSA"}},
		{name: "ECDH", family: "ECDH", pattern: "ECDH[E][-{ellipticCurve}]",
			quantum: &zero, unresolved: true, aliases: []string{"ECDH"}},
		{name: "x25519", family: "ECDH", pattern: "x25519|x448", curve: "other/Curve25519",
			quantum: &zero, aliases: []string{"x25519"}},
		{name: "Ed25519", family: "EdDSA", pattern: "Ed(25519|448)[(ph|ctx)]", curve: "other/Ed25519",
			quantum: &zero, aliases: []string{"Ed25519"}},
		{name: "Ed448", family: "EdDSA", pattern: "Ed(25519|448)[(ph|ctx)]", curve: "other/Ed448",
			quantum: &zero, aliases: []string{"Ed448"}},
		{name: "DSA", family: "DSA", pattern: "DSA[-{keyLength}][-{hashAlgorithm}]",
			quantum: &zero, unresolved: true, aliases: []string{"DSA"}},
		{name: "FFDH", family: "FFDH", pattern: "FFDH[E][-{namedGroup}]",
			quantum: &zero, unresolved: true, aliases: []string{"FFDH", "DH"}},
		{name: "SHA-2", family: "SHA-2", pattern: "SHA-(224|256|384|512|512/224|512/256)",
			unresolved: true, aliases: []string{"SHA-2", "SHA2"}},
		{name: "SHA-3", family: "SHA-3", pattern: "SHA3-(224|256|384|512)",
			unresolved: true, aliases: []string{"SHA-3", "SHA3"}},
		{name: HybridX25519MLKEM768, primitive: "kem",
			aliases: []string{HybridX25519MLKEM768, "X25519-ML-KEM-768"}},
		{name: HybridP256MLKEM768, primitive: "kem", aliases: []string{HybridP256MLKEM768}},
		{name: HybridP384MLKEM1024, primitive: "kem", aliases: []string{HybridP384MLKEM1024}},
	}
	for _, size := range []string{"", "128", "192", "256"} {
		name := "AES-GCM"
		aliases := []string{name, "AES/GCM/NoPadding"}
		if size != "" {
			name = "AES-" + size + "-GCM"
			aliases = []string{name, "AES" + size + "-GCM", "AES_" + size + "_GCM"}
		}
		entries = append(entries, binding{
			name: name, family: "AES", pattern: "AES[-(128|192|256)][-(GCM|CCM)][-{tagLength}][-{ivLength}]",
			mode: "gcm", parameter: size, unresolved: size == "", aliases: aliases,
		})
	}
	for _, size := range []string{"224", "256", "384", "512", "512/224", "512/256"} {
		name := "SHA-" + size
		entries = append(entries, binding{
			name: name, family: "SHA-2", pattern: "SHA-(224|256|384|512|512/224|512/256)",
			parameter: size, aliases: []string{name, "SHA" + size, "SHA2-" + size},
		})
	}
	for _, size := range []string{"224", "256", "384", "512"} {
		name := "SHA3-" + size
		entries = append(entries, binding{
			name: name, family: "SHA-3", pattern: "SHA3-(224|256|384|512)",
			parameter: size, aliases: []string{name, "SHA-3-" + size, "SHA3_" + size},
		})
	}
	for _, variant := range []struct {
		family, compact, pattern string
		size                     string
		level                    int
	}{
		{"ML-KEM", "MLKEM", "ML-KEM-(512|768|1024)", "512", 1},
		{"ML-KEM", "MLKEM", "ML-KEM-(512|768|1024)", "768", 3},
		{"ML-KEM", "MLKEM", "ML-KEM-(512|768|1024)", "1024", 5},
		{"ML-DSA", "MLDSA", "ML-DSA-(44|65|87)", "44", 2},
		{"ML-DSA", "MLDSA", "ML-DSA-(44|65|87)", "65", 3},
		{"ML-DSA", "MLDSA", "ML-DSA-(44|65|87)", "87", 5},
	} {
		name := variant.family + "-" + variant.size
		entries = append(entries, binding{
			name: name, family: variant.family, pattern: variant.pattern, parameter: variant.size,
			quantum: &variant.level, aliases: []string{name, variant.compact + variant.size, variant.compact + "-" + variant.size},
		})
	}
	return append(entries, sensorBindings(&zero)...)
}

func sensorBindings(zero *int) []binding {
	entries := []binding{
		{name: "MD5", family: "MD5", pattern: "MD5", aliases: []string{"MD5"}},
		{name: "SHA-1", family: "SHA-1", pattern: "SHA-1", aliases: []string{"SHA-1"}},
		{name: "RSA-PKCS1-1.5-MD5", family: "RSASSA-PKCS1", pattern: "RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]",
			padding: "pkcs1v15", quantum: zero, unresolved: true, aliases: []string{"RSA-PKCS1-1.5-MD5"}},
		{name: "3DES-CBC", family: "3DES", pattern: "3DES[-{keyLength}][-{mode}]", mode: "cbc", aliases: []string{"3DES-CBC"}},
		{name: "RC4-128", family: "RC4", pattern: "RC4[-{keyLength}]", parameter: "128", aliases: []string{"RC4-128"}},
		{name: "RC4-256", family: "RC4", pattern: "RC4[-{keyLength}]", parameter: "256", aliases: []string{"RC4-256"}},
		{name: "EdDSA", family: "EdDSA", pattern: "Ed(25519|448)[(ph|ctx)]", quantum: zero, unresolved: true, aliases: []string{"EdDSA"}},
		{name: "ChaCha20-Poly1305", family: "ChaCha20", pattern: "ChaCha20-Poly1305", aliases: []string{"ChaCha20-Poly1305"}},
		{name: "PBKDF2", family: "PBKDF2", pattern: "PBKDF2[-{hashAlgorithm}][-{iterations}][-{dkLen}]", unresolved: true, aliases: []string{"PBKDF2"}},
	}
	for _, hash := range []string{"SHA-1", "SHA-256", "SHA-384", "SHA-512"} {
		for _, b := range []binding{
			{name: "RSA-PKCS1-1.5", family: "RSASSA-PKCS1", pattern: "RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]", padding: "pkcs1v15", quantum: zero, unresolved: true},
			{name: "RSA-PSS", family: "RSASSA-PSS", pattern: "RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]", padding: "other", quantum: zero, unresolved: true},
			{name: "RSA-OAEP", family: "RSAES-OAEP", pattern: "RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]", padding: "oaep", quantum: zero, unresolved: true},
			{name: "ECDSA", family: "ECDSA", pattern: "ECDSA[-{ellipticCurve}][-{hashAlgorithm}]", quantum: zero, unresolved: true},
			{name: "DSA", family: "DSA", pattern: "DSA[-{keyLength}][-{hashAlgorithm}]", quantum: zero, unresolved: true},
			{name: "HMAC", family: "HMAC", pattern: "HMAC[-{hashAlgorithm}][-{tagLength}]", unresolved: true},
		} {
			b.name += "-" + hash
			b.aliases = []string{b.name}
			entries = append(entries, b)
		}
	}
	for _, pair := range [][2]string{{"nist/P-256", "SHA-256"}, {"nist/P-384", "SHA-384"}, {"nist/P-521", "SHA-512"}} {
		name := "ECDSA-" + pair[0] + "-" + pair[1]
		entries = append(entries, binding{name: name, family: "ECDSA", pattern: "ECDSA[-{ellipticCurve}][-{hashAlgorithm}]", curve: pair[0], quantum: zero, aliases: []string{name}})
	}
	for _, group := range []string{"group1", "group14", "group15", "group16", "group17", "group18"} {
		name := "FFDHE-" + group
		entries = append(entries, binding{name: name, family: "FFDH", pattern: "FFDH[E][-{namedGroup}]", parameter: group, quantum: zero, aliases: []string{name}})
	}
	for _, size := range []string{"128", "192", "256"} {
		for _, mode := range []string{"CBC", "CTR", "KW"} {
			pattern := "AES[-(128|192|256)][-(ECB|CBC|CFB(1|8|64|128)|OFB|CTR|XTS|CTS)][-{padding}][-{ivlen}]"
			registryMode := strings.ToLower(mode)
			if mode == "KW" {
				pattern = "AES[-(128|192|256)][-(KW|KWP)]"
				registryMode = ""
			}
			name := "AES-" + size + "-" + mode
			entries = append(entries, binding{name: name, family: "AES", pattern: pattern, parameter: size, mode: registryMode, aliases: []string{name}})
		}
	}
	return entries
}
