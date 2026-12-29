package pqc.cnsa

import rego.v1

violations contains {"rule": "CNSA2-ASYM-QUANTUM-VULN", "asset": f.ref} if {
	some f in input.facts
	f.classical_signature
}

violations contains {"rule": "CNSA2-ASYM-QUANTUM-VULN", "asset": f.ref} if {
	some f in input.facts
	f.classical_asymmetric
}

violations contains {"rule": "CNSA2-SYM-WEAK", "asset": f.ref} if {
	some f in input.facts
	f.symmetric_bits > 0
	f.symmetric_bits < 256
}

violations contains {"rule": "CNSA2-SYM-WEAK", "asset": f.ref} if {
	some f in input.facts
	f.hash_bits > 0
	f.hash_bits < 384
}
