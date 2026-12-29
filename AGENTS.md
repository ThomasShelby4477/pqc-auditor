
# AGENTS.md — Engineering Constitution for pqc-auditor

You are building an enterprise-grade Post-Quantum Cryptography (PQC) CBOM Auditor in Go + Linux CO-RE eBPF.
Prioritize **verifiable evidence, determinism, and zero false positives** over feature sprawl.

---

## 1. Hard Invariants (Non-Negotiable)
Never compromise these rules under any circumstance:

1. **Ground-Truth Protection:** Never weaken, delete, or alter `specs/**` or `benchmarks/ground_truth/**` to make failing code pass. Fix the implementation instead.
2. **Strict CycloneDX 1.7 Compliance:**
   - All CBOM output must pass JSON Schema validation against `specs/bom-1.7.schema.json`.
   - Use `type: "cryptographic-asset"`, variant names from `specs/cryptography-defs.json`, and enum identifiers from `specs/cryptography-defs.schema.json`.
   - Never emit deprecated 1.6 fields (`curve`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `cryptoRefArray`). Use `ellipticCurve` and `relatedCryptographicAssets`.
   - Attach CycloneDX 1.7 `citations` proving which sensor (`static_ast`, `artifact_cert`, `network_tls`, `ebpf_uprobe`) observed each asset.
   - Distinguish **Presence vs. Usage**: bundled-only crypto links via `dependencies[].provides`; actively invoked crypto links via `dependencies[].dependsOn`.
   - Set `nistQuantumSecurityLevel: 0` for all quantum-vulnerable asymmetric primitives (RSA, ECDSA, ECDH, DSA, DH, Ed25519/Ed448).
3. **Zero Secret Leakage & Zero Telemetry:**
   - Never populate `relatedCryptoMaterialProperties.value` for private keys, symmetric keys, tokens, or secrets (metadata only).
   - No outbound network calls except to endpoints explicitly supplied by the user during network probing.
   - Never shell out to external scanners (`cbomkit`, `cdxgen`, `openssl`) inside `internal/sensors/`. External tools are allowed ONLY in `benchmarks/runner/`.
4. **No Fake Shortcuts:**
   - **Static analysis:** Regex scanning over source code is banned. Use proper AST parsing (Tree-sitter or language-native AST) with intra-file variable/constant resolution. If a parameter cannot be resolved statically, set `ParameterUnresolved: true` rather than guessing.
   - **eBPF runtime tracing:** Must compile cleanly across host OSes using `//go:build linux` and `!linux` stubs. Never silently return empty observations if permissions, BTF, or symbols are missing—return a structured error. Never claim eBPF kernel verification passed unless executed in a real Linux VM (`make test-ebpf-vm`).
   - **Policy & Risk:** Every PASS/WARN/FAIL verdict must map to a cited clause in `specs/mandates/`. No opaque/arbitrary heuristic scores; Mosca scoring must output an explicit `FormulaTrace`.

---

## 2. Architectural Autonomy ("Better Idea" Protocol)
You are expected to think like a principal security engineer, not a blind code typist.

- **Free to optimize inside `internal/` and `bpf/`:** You may choose better libraries, cleaner package layouts, superior AST/IR traversal strategies, more resilient OpenSSL 3.x / Go `crypto/tls` eBPF hook targets, or faster concurrency models than initially sketched.
- **Allowed to propose contract upgrades:** If you identify a cleaner or more extensible design for `pkg/contracts/*.go` (e.g., better streaming, richer provenance, tighter CycloneDX 1.7 alignment), **propose the exact diff and rationale in a short `DESIGN NOTE` before editing `pkg/contracts/`**, then implement once approved (or document it in `docs/adr/` if working autonomously on a dedicated branch).
- **Explain trade-offs:** Whenever you deviate from the baseline plan in `ARCHITECTURE.md`, state in 3–5 lines: *what you changed, why it is strictly better, and what edge case it prevents*.

---

## 3. Verification Gate (Required Before Finishing Any Task)
Run and report actual command output for:
1. `go vet ./...`
2. `go test -race ./...`
3. `make validate-cbom` (validates emitted CBOM fixtures against `specs/bom-1.7.schema.json`)
4. If `bpf/` or `internal/sensors/runtime/` changed: run `make test-ebpf-vm` inside the Linux VM harness.

Every new parser, sensor rule, or normalizer mapping MUST include both a **positive test** and a **negative decoy test** (e.g., `"RSA-2048"` in a comment, docstring, or log line must produce zero findings).
