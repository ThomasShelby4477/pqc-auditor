# PQC Auditor

`pqc-audit` is a zero-privilege, zero-telemetry Post-Quantum Cryptography (PQC) CBOM auditor. It inventories cryptography in local artifacts and explicitly selected TLS and SSH endpoints, then emits schema-validated CycloneDX 1.7 and SARIF 2.1.0. Embedded OPA/Rego rules produce deterministic verdicts from observed evidence. Supply data shelf life, migration time, and quantum horizon in years to get Mosca scoring with an explicit `X + Y > Z` formula trace.

## Install

```sh
go install github.com/ThomasShelby4477/pqc-auditor/cmd/pqc-audit@v1.0.0
pqc-audit version
```

Download your Linux or macOS archive for amd64 or arm64, `checksums.txt`, and `checksums.txt.sigstore.json` to the same directory. [GitHub Releases](https://github.com/ThomasShelby4477/pqc-auditor/releases)

Verify the release workflow identity and SHA-256 checksum before unpacking.

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity 'https://github.com/ThomasShelby4477/pqc-auditor/.github/workflows/release.yml@refs/tags/v1.0.0' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' checksums.txt
shasum -a 256 --check --ignore-missing checksums.txt
```

Each archive also has its own Sigstore bundle. Add the extracted `pqc-audit` binary to your `PATH`.

## Quickstart

```sh
pqc-audit scan --path ./artifacts \
  --tls service.example:443 --ssh service.example:22 \
  --chrome-roots ./chrome-roots.pem \
  --cbom audit.cdx.json --sarif audit.sarif.json \
  --mosca-x 7 --mosca-y 4 --mosca-z 10 --fail-on enforced
```

Use any combination of a local path and repeatable TLS or SSH endpoints. TLS records the handshake negotiated by the probe. SSH records the server's initial algorithm offer. Designate an Aadhaar ASA termination point with `--uidai-asa HOST:PORT` alongside its matching `--tls` input. Chrome enforcement requires an explicitly supplied offline PEM bundle of Chrome trust anchors via `--chrome-roots`. Without the bundle or a hostname-verified path to a designated root, the scan reports unestablished Chrome coverage. The runner's OS trust store is never substituted for the Chrome Root Store.

Exit code `0` means the scan completed below the chosen threshold. The default `enforced` returns `1` for a binding deadline or browser enforcement `FAIL`, including before the effective date. Use `fail` to gate on any `FAIL`, `warn` for `WARN` or `FAIL`, and `none` to disable verdict gating. Exit code `2` means invalid arguments, incomplete collection, or a pipeline error. Incomplete scans may emit reports for the observations collected.

### GitHub Actions

```yaml
jobs:
  crypto-audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v6
      - uses: ThomasShelby4477/pqc-auditor@v1.0.0
        id: audit
        with:
          path: ./artifacts
          tls: |
            service.example:443
          chrome-roots: ./ci/chrome-roots.pem
          version: v1.0.0
      - uses: actions/upload-artifact@v7
        if: ${{ always() && (steps.audit.outputs.cbom-file != '' || steps.audit.outputs.sarif-file != '') }}
        with:
          name: crypto-audit
          path: |
            ${{ steps.audit.outputs.cbom-file }}
            ${{ steps.audit.outputs.sarif-file }}
```

The action defaults to `fail-on: enforced`. It exposes `cbom-file`, `sarif-file`, and `exit-code` before propagating the CLI exit code, so the upload step can retain reports from a failed gate. Supply `tls`, `ssh`, and `uidai-asa` lists with one endpoint per line. Report destinations default to `pqc-audit.cdx.json` and `pqc-audit.sarif.json` and can be set with `cbom-out` and `sarif-out`. Omit `version` to build from the action ref. Provide `chrome-roots` explicitly for Chrome coverage.

## Mandate coverage

| Enforcement class | Policy and effective date | Scope and verdict |
| --- | --- | --- |
| `BINDING_DEADLINE` | [UIDAI Circular 12 of 2026](specs/mandates/uidai-circular-12-2026.yaml) · Jan 15, 2027 | Explicitly designated Aadhaar ASA TLS termination points (firewalls, load balancers, API gateways, proxies, and app servers). TLS below 1.3 or TLS 1.3 with observed classical-only key establishment is a `FAIL`. Accepted groups are `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-768`, and `ML-KEM-1024`. An unavailable or unclassified group produces a coverage diagnostic. |
| `BROWSER_ENFORCEMENT` | [Chrome ECDSA P-256 CA distrust](specs/mandates/chrome-p256-2027.yaml) · Mar 15, 2027 at 00:00 UTC | Public TLS server paths verified for the hostname against explicitly designated Chrome trust anchors. P-256 roots, intermediates, and cross-signed CAs on those paths are a `FAIL`, with no grandfathering. P-256 subscriber certificates are a `WARN`. Private PKIs and paths without verified Chrome trust are outside scope. |
| `REGULATORY_ADVISORY` | [CERT-In CIAD-2026-0063](specs/mandates/cert-in-ciad-2026-0063.yaml) | `WARN` on observed TLS 1.2, or a known TLS 1.3 group other than `X25519MLKEM768` or interim P-384. `FAIL` on certificate RSA keys below 2048 bits or observed MD5/SHA-1 in certificate or JOSE evidence. The hash rule excludes self-signed roots. |
| `REGULATORY_ADVISORY` | [RBI Q-SAFE / SETU](specs/mandates/rbi-q-safe.yaml) | `WARN` for observed quantum-vulnerable transport key exchange when Mosca yields `X + Y > Z`. The pinned mandate covers TLS and SSH. v1.0 evaluates this rule from negotiated TLS evidence. SSH offers are inventory evidence. Quantum-vulnerable certificate or JOSE signatures also produce a `WARN`. |
| `INTERNAL_BASELINE` | [CNSA 2.0](specs/mandates/cnsa-2.0.yaml) · Dec 31, 2030 in the baseline | `WARN` on observed quantum-vulnerable asymmetric key establishment or signatures. `FAIL` on identified symmetric ciphers below 256 bits or identified hashes below 384 bits. |

### Recorded scan excerpts

Live endpoint configurations and deadline countdowns vary over time.

```text
$ pqc-audit scan --tls cloudflare.com:443 --tls google.com:443 --chrome-roots /tmp/roots.pem --fail-on enforced
Scan complete · 28 assets · 23 findings
BROWSER_ENFORCEMENT
  FAIL CHROME-2027-P256-CA · X.509 "CN=WE1,O=Google Trust Services,C=US" (intermediate/cross-signed CA, SHA-256 1dfc1605) · effective 2027-03-15 (76 days remaining) · cloudflare.com:443 [RUNTIME_SHADOW]
  WARN CHROME-2027-P256-LEAF · X.509 "CN=*.google.com" (leaf, SHA-256 c2d6d883) · google.com:443 [RUNTIME_SHADOW]
  WARN CHROME-2027-P256-LEAF · X.509 "CN=cloudflare.com" (leaf, SHA-256 8c52547f) · cloudflare.com:443 [RUNTIME_SHADOW]
```

```text
$ pqc-audit scan --tls github.com:443 --uidai-asa github.com:443 --fail-on enforced
Scan complete · 11 assets · 12 findings
BINDING_DEADLINE
  FAIL UIDAI-2026-TLS-KEX · TLS github.com:443 · effective 2027-01-15 (17 days remaining)
```

## CycloneDX evidence

This schema-valid excerpt comes from the [emitter's test fixture](internal/emit/cyclonedx17_test.go). `provides` records presence and `dependsOn` records usage evidence in this fixture. Citations identify the sensor and point to each observation.

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "component": {"type": "application", "bom-ref": "pqc-auditor:target", "name": "example audit target", "version": "1.0.0"},
    "tools": { "components": [
      {"type": "application", "bom-ref": "pqc-auditor:sensor:artifact_cert", "name": "artifact_cert"},
      {"type": "application", "bom-ref": "pqc-auditor:sensor:ebpf_uprobe", "name": "ebpf_uprobe"},
      {"type": "application", "bom-ref": "pqc-auditor:sensor:static_ast", "name": "static_ast"},
      {"type": "application", "name": "pqc-audit", "version": "1.0.0"}
    ] }
  },
  "components": [
    {
      "type": "cryptographic-asset", "bom-ref": "k-cert", "name": "test certificate",
      "cryptoProperties": {
        "assetType": "certificate",
        "certificateProperties": {"relatedCryptographicAssets": [{"type": "algorithm", "ref": "z-ecdsa"}, {"type": "publicKey", "ref": "m-04"}]}
      },
      "evidence": {"occurrences": [{"location": "bundle.pem"}]}
    },
    {
      "type": "cryptographic-asset", "bom-ref": "m-04", "name": "public-key",
      "cryptoProperties": {
        "assetType": "related-crypto-material",
        "relatedCryptoMaterialProperties": {"type": "public-key", "relatedCryptographicAssets": [{"type": "algorithm", "ref": "z-ecdsa"}]}
      },
      "evidence": {"occurrences": [{"location": "bundle.pem"}]}
    },
    {
      "type": "cryptographic-asset", "bom-ref": "z-ecdsa", "name": "ECDSA-nist/P-256",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {"algorithmFamily": "ECDSA", "primitive": "signature", "ellipticCurve": "nist/P-256", "nistQuantumSecurityLevel": 0}
      },
      "evidence": {"occurrences": [{"location": "./src/app.go", "line": 19, "symbol": "app.UseECDSA"}, {"location": "./src/app.go", "line": 45, "symbol": "EVP_PKEY_derive"}]}
    }
  ],
  "dependencies": [
    {"ref": "k-cert"},
    {"ref": "m-04"},
    {"ref": "pqc-auditor:target", "dependsOn": ["z-ecdsa"], "provides": ["k-cert", "m-04"]},
    {"ref": "z-ecdsa"}
  ],
  "citations": [
    {"pointers": ["/components/0", "/components/0/evidence/occurrences/0"], "timestamp": "2026-03-12T14:31:09.00001252Z", "attributedTo": "pqc-auditor:sensor:artifact_cert"},
    {"pointers": ["/components/1", "/components/1/evidence/occurrences/0"], "timestamp": "2026-03-12T14:31:09.00001252Z", "attributedTo": "pqc-auditor:sensor:artifact_cert"},
    {"pointers": ["/components/2", "/components/2/evidence/occurrences/1"], "timestamp": "2026-03-12T14:31:09.00001252Z", "attributedTo": "pqc-auditor:sensor:ebpf_uprobe"},
    {"pointers": ["/components/2", "/components/2/evidence/occurrences/0"], "timestamp": "2026-03-12T14:31:09.00001252Z", "attributedTo": "pqc-auditor:sensor:static_ast"}
  ]
}
```

## Security and privacy

- Local scanning, policy evaluation, and schema validation run offline without elevated privileges or telemetry. Active probes connect only to the endpoints you specify.
- The artifact scanner reads certificate bags and chains from supported PKCS#12 and JKS keystores. It skips private key material. Encrypted stores that require a password produce a diagnostic in the CLI.
- JOSE inventory uses header metadata and SHA-256 hashes `kid`. Private keys, symmetric keys, token values, and other secrets are excluded from report values.
- Reports can contain certificate identities, endpoint names, and artifact paths. Use your normal access controls when retaining them in CI.

## Roadmap

| Release | Scope |
| --- | --- |
| v1.0 | Local artifact inventory, explicit TLS and SSH probes, correlation, embedded mandate rules, Mosca, CycloneDX 1.7, SARIF 2.1.0, and CI gating. |
| v1.1 | AST-based static analysis with intra-file resolution, starting with Go, plus benchmark coverage against CBOMkit and cdxgen. |
| v1.2 | Linux CO-RE eBPF evidence for OpenSSL 3.x and Go TLS, with structured prerequisite errors and verification in a Linux VM. |
