package pqc.certin

import rego.v1

violations contains {"rule": "CERTIN-2026-TLS-HYBRID", "asset": f.ref} if {
	some f in input.facts
	f.version == "1.2"
}

violations contains {"rule": "CERTIN-2026-TLS-HYBRID", "asset": f.ref} if {
	some f in input.facts
	f.version == "1.3"
	f.group != ""
	not f.group in {"X25519MLKEM768", "CurveP384", "secp384r1", "nist/P-384"}
}

violations contains {"rule": "CERTIN-2026-WEAK-ASYM", "asset": f.ref} if {
	some f in input.facts
	f.rsa_bits > 0
	f.rsa_bits < 2048
}

violations contains {"rule": "CERTIN-2026-WEAK-ASYM", "asset": f.ref} if {
	some f in input.facts
	f.certificate_or_jose
	not f.self_signed_root
	f.hash in {"MD5", "SHA-1"}
}
