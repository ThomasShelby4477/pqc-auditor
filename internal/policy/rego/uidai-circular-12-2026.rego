package pqc.uidai

import rego.v1

violations contains {"rule": "UIDAI-2026-TLS-KEX", "asset": f.ref} if {
	some f in input.facts
	f.asa
	f.version == "1.2"
}

violations contains {"rule": "UIDAI-2026-TLS-KEX", "asset": f.ref} if {
	some f in input.facts
	f.asa
	f.version == "1.3"
	f.classical_kex
	not f.group in input.accepted_uidai_groups
}
