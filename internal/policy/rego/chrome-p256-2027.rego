package pqc.chrome

import rego.v1

violations contains {"rule": "CHROME-2027-P256-CA", "asset": f.ref} if {
	some f in input.facts
	f.chrome_role == "ca"
	f.curve == "nist/P-256"
}

violations contains {"rule": "CHROME-2027-P256-LEAF", "asset": f.ref} if {
	some f in input.facts
	f.chrome_role == "leaf"
	f.curve == "nist/P-256"
}
