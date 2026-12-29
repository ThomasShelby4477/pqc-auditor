
# Repository Architecture & Build Roadmap

## Directory Layout
Flexible inside `internal/` and `bpf/` (Codex may refine package boundaries if cleaner).
`specs/` and `benchmarks/ground_truth/` are strictly human-verified ground truth.

pqc-auditor/
├── AGENTS.md                          # Engineering constitution & autonomy rules
├── ARCHITECTURE.md                    # This file
├── Makefile                           # Host tests vs. Linux VM eBPF harness
├── go.mod
├── docs/
│   └── adr/                           # Short Architecture Decision Records when Codex improves design
├── specs/                             # READ-ONLY: pinned schemas & regulatory mandates
│   ├── bom-1.7.schema.json            # CycloneDX 1.7 JSON Schema
│   ├── cryptography-defs.schema.json  # Registry schema and identifier enums
│   ├── cryptography-defs.json         # Algorithm variants and curve aliases
│   ├── jsf-0.82.schema.json           # Sibling signature schema
│   ├── spdx.schema.json               # Sibling SPDX license schema
│   └── mandates/
│       ├── cnsa-2.0.yaml
│       ├── nist-ir-8547.yaml
│       ├── cert-in-ciad-2026-0063.yaml
│       ├── rbi-q-safe.yaml
│       └── chrome-p256-2027.yaml
├── pkg/
│   └── contracts/                     # Canonical IR & module interfaces
│       ├── ir.go
│       ├── sensors.go
│       ├── policy.go
│       └── emitter.go
├── bpf/                               # Linux CO-RE eBPF C probes (bpf2go / cilium/ebpf)
│   ├── headers/vmlinux.h
│   ├── openssl_uprobe.c               # OpenSSL 3.x EVP / TLS group hooks
│   └── go_tls_uprobe.c                # Go crypto/tls uprobe hooks
├── internal/
│   ├── normalize/                     # Alias -> CycloneDX 1.7 canonical registry
│   ├── cdxschema/                     # Offline validation for the pinned schema set
│   ├── sensors/
│   │   ├── static/                    # AST + intra-file constant tracking (Go, Python, Java)
│   │   ├── artifact/                  # X.509, PEM, PKCS12, JKS, JWT, OCI image layers
│   │   ├── network/                   # Active TLS 1.2/1.3 & SSH handshake + cert chain prober
│   │   └── runtime/                   # Linux eBPF loader + non-Linux build-tag stub
│   ├── correlator/                    # Deduplication + Presence vs. Usage state machine
│   ├── policy/
│   │   ├── engine.go                  # Embedded OPA/Rego evaluator + Mosca risk calculator
│   │   └── rego/                      # Deterministic policy packs per mandate
│   └── emit/
│       ├── cyclonedx17.go             # Strict CycloneDX 1.7 serializer + schema validator
│       └── sarif.go                   # SARIF 2.1.0 output for GitHub/GitLab Code Scanning
├── cmd/
│   └── pqc-audit/                     # Single zero-telemetry CLI binary
├── scripts/
│   └── vm/                            # Disposable Linux VM (Lima/QEMU) for real eBPF tests
└── benchmarks/
    ├── ground_truth/                  # READ-ONLY: manually verified real open-source inventories
    ├── runner/                        # Precision, recall, FP-rate & latency vs CBOMkit/cdxgen
    └── targets/                       # Pinned real repos & container digests

## Execution Milestones (One Branch / Fresh Codex Session Per Milestone)
- M0 (Human): Commit specs/, AGENTS.md, ARCHITECTURE.md, pkg/contracts/, and 3 ground-truth repos.
- M1: Normalizer + CycloneDX 1.7 Emitter + JSON Schema validation gate.
- M2: Artifact Prober (X.509/PEM/PKCS12/JWT) + Active Network TLS/SSH Prober.
- M3: AST Static Sensor (Go + Python first; Java after precision exceeds 90%) + decoy tests.
- M4: Linux CO-RE eBPF Runtime Tracer (OpenSSL 3.x + Go TLS) + Correlator (Presence vs. Usage).
- M5: OPA/Rego Mandate Packs + Mosca Scoring + SARIF + Head-to-Head Benchmark Runner.
