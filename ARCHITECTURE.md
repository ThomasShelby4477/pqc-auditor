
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
│       ├── uidai-circular-12-2026.yaml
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
│   │   ├── static/                    # AST + intra-file constant tracking (v1.1)
│   │   ├── artifact/                  # X.509, PEM, PKCS12, JKS, JWT, OCI image layers
│   │   ├── network/                   # Active TLS 1.2/1.3 & SSH handshake + cert chain prober
│   │   └── runtime/                   # Linux eBPF loader + non-Linux build-tag stub (v1.2)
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

## Release sequence

| Release | Scope |
| --- | --- |
| v1.0 Core Zero-Privilege Auditor | M0 pinned contracts and ground truth, M1 normalization and CycloneDX 1.7 validation, M2 local artifact and explicit TLS/SSH probes, deterministic correlation, embedded OPA/Rego and Mosca, SARIF, and the `pqc-audit` CLI |
| v1.1 Static analysis and benchmarks | Pure Go `go/ast` first, validated Python and Java AST strategies with intra-file resolution and decoy tests, and the benchmark runner against CBOMkit and cdxgen |
| v1.2 Linux runtime tracing | Linux CO-RE eBPF tracing for OpenSSL 3.x and Go TLS, under the existing `contracts.RuntimeTracer` interface, with structured prerequisite errors and Linux VM verification |

## Core auditor

Use any combination of `--path`, repeatable `--tls HOST:PORT`, and repeatable `--ssh HOST:PORT`. A TLS probe records what its TLS 1.2/1.3 handshake negotiated. An SSH probe records its peer's initial KEXINIT offer. Applications can opt a scanned TLS termination point into UIDAI scope with `--uidai-asa HOST:PORT`. For Chrome policy, `--chrome-roots FILE.pem` takes a caller-maintained offline bundle of Chrome trust anchors and verifies paths against it for the target hostname.

```sh
pqc-audit scan --path ./artifacts --tls service.example:443 --ssh service.example:22 \
  --uidai-asa service.example:443 --chrome-roots ./chrome-roots.pem \
  --cbom out.cdx.json --sarif out.sarif.json \
  --mosca-x 7 --mosca-y 4 --mosca-z 10 --fail-on enforced
```

CBOM and SARIF destinations are optional. The CLI validates and stages requested reports before publishing each by rename. A destination that aliases an artifact observed in the scan is rejected. The terminal summary includes mandate scope diagnostics and UTC countdowns for effective dates. Supply all three Mosca values together to evaluate `X + Y > Z`.

Exit code `0` indicates a complete scan below the selected threshold. Exit code `1` indicates a threshold breach. The default `enforced` gates on any binding deadline or browser enforcement `FAIL`, including before its effective date. `fail` gates on any `FAIL`, `warn` gates on `WARN` or `FAIL`, and `none` disables verdict gating. Exit code `2` indicates invalid arguments, incomplete collection, or a pipeline error. Incomplete collection can produce reports of the observed subset and is identified in the terminal summary.

The CLI embeds the pinned registry, schemas, and mandate data. Policy evaluation and trust verification run locally. Supported artifact types and scanner diagnostics are described in ADR 0002. The CLI reports password requirements for encrypted keystores. Integrations that need to open them can use the per-file password provider on `ConfigurableArtifactProber`.
