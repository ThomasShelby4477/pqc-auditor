# 0003 Policy posture and correlator

**Status** Accepted for v1.0

## Decision

- Add enforcement status, optional UTC effective date, and authority reference to policy findings. Load finding metadata and UIDAI's accepted groups directly from the five pinned mandate files. Embed one Rego module per mandate and restrict evaluation to the deterministic builtins needed by those modules. Emit a verdict only when a clause is applicable and evidence establishes a violation. Report coverage gaps separately.
- Honor the pinned decision immediately for scoped UIDAI and Chrome CA violations. The effective date drives UTC countdown and past-due text. Chrome leaf migration remains a warning without a cutoff date. Default CI gating checks for `FAIL` findings from binding deadlines and browser enforcement. Regulatory advisories and internal baseline failures have their own summary groups.
- Require explicit ASA endpoint designation and offline, hostname-verified TLS paths anchored in caller-designated Chrome roots. Evaluate the CA's own public-key curve for the CA rule and the subscriber's own curve for the leaf rule. A supplied bundle represents the caller's Chrome scope. Other paths and unverified peer material can still contribute inventory evidence.
- Retain optional Mosca results with the original inputs, comparison and margin. The omitted state has no result. Explicit zero and equality cases are evaluated and are non-urgent. Require negotiated quantum-vulnerable key establishment for the RBI transit clause. An SSH KEXINIT establishes advertised presence. JOSE protected headers identify declared algorithms and support inventory without asserting key length, provenance or verification.
- Key certificates by DER SHA-256. Retain all distinct observations and reject conflicting certificate metadata and unresolved certificate references. A presented peer certificate carries TLS usage evidence. An offline-added trust anchor carries presence evidence. Same-subject reissues have independent identities. Keep ordered peer and verified paths, and retain links only when supplied by the sensor's observed or verified relationships.
- Key TLS protocol assets by address and verification name. Scope algorithm relationships by parent observation and role. Preserve SSH offer order and cipher directions on the protocol evidence. Model hybrid constituents as dependencies of the hybrid, and classify only the negotiated hybrid as a TLS usage observation. The scanner explicitly offers the pinned Go toolchain’s hybrid and standalone ML-KEM groups, with separate constituent references for each hybrid. Emit provenance locations in SARIF and the CycloneDX 1.7 citation graph.

## Roadmap and implementation trade-offs

Core correlation, policy, SARIF, and the CLI now ship with M0–M2 in v1.0. This gives users an auditable inventory from ordinary file access and explicit network probes before AST and kernel tracing arrive.

The two release increments are independent. v1.1 adds AST and benchmark work, and v1.2 adds Linux probes through the existing runtime contract. Scans on unprivileged hosts can surface incomplete TLS or SSH evidence without waiting for a kernel tracer.

Scope and enforcement are evaluated independently. A P-256 leaf under a P-384 hierarchy can receive migration guidance without tripping the enforced CA gate. A scoped binding failure can also gate CI before its cutoff.
