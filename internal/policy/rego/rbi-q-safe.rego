package pqc.rbi

import rego.v1

violations contains {"rule": "RBI-QSAFE-HNDL-TRANSIT", "asset": f.ref} if {
	some f in input.facts
	f.classical_kex
	input.urgent
}

violations contains {"rule": "RBI-QSAFE-INVENTORY-SIG", "asset": f.ref} if {
	some f in input.facts
	f.certificate_or_jose
	f.classical_signature
}
