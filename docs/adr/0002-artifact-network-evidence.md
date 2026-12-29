# 0002 Artifact and network evidence

**Status** Accepted for Milestone 2

## Contract

`CryptoObservation` carries optional typed X.509, TLS, SSH and JOSE evidence. Certificate evidence includes the SHA-256 digest of the DER certificate, subject and issuer DNs, validity, public-key type, size and curve, signature algorithm and CA status. Issuer observation IDs require a matching issuer DN and a valid signature under the issuer certificate. A P-256 CA is identifiable by `IsCA` and `nist/P-256`. The cutoff rule belongs to Milestone 5.

TLS records the version, cipher suite and group reported by the Go connection state. It preserves the ordered peer list and any paths verified offline with caller-supplied roots. A verified path can include a root the peer omitted. Successful handshakes can inventory untrusted certificates. SSH records the complete KEX and host-key lists and both directional cipher lists from the first server KEXINIT. `network_ssh` identifies the sensor, and `ADVERTISED` maps to CycloneDX `provides`. TLS negotiation maps to `dependsOn` when correlated as runtime evidence.

`ConfigurableArtifactProber` extends the path scanner with a bounded read size and a per-file password provider. The scanner clears provider buffers and returns structured diagnostics with the artifact path, format and error code. JOSE evidence retains recognized `alg` and `enc` names and a SHA-256 digest of `kid`. The scanner recognizes compact JOSE, compact values under known JSON token keys and flattened JSON JOSE with a protected header.

## Implementation decisions

- The baseline listed two keystore libraries. The checkout had neither module, so `third_party/` pins the production sources and license files from go-pkcs12 v0.8.0 and keystore-go v4.6.0. The PKCS#12 adapter reuses authenticated SafeContents decoding and copies certificate bags only. It bounds password derivation parameters and skips key bags, including shrouded private keys. The JKS adapter verifies the store integrity digest while streaming past opaque private-key bytes, then retains the accompanying certificate chain.
- The TLS probe uses explicit trust anchors and offline verification. This preserves the difference between a peer-supplied chain and a verified path without fetching missing issuers or invoking platform trust evaluation. The SSH probe stops after accepting a bounded, syntactically valid initial KEXINIT. An advertised algorithm remains presence evidence even when its wire identifier has no pinned registry variant.
- The emitter uses CycloneDX certificate subject, issuer and validity fields and protocol cipher suite and group fields. Auditor properties retain key-size and CA metadata and the per-endpoint ordered TLS chains and SSH offers. Certificate IDs resolve to BOM references. The DER digest uses an auditor property because the pinned schema describes `certificateProperties.fingerprint` as excluding the signature.

For v1.0, the pinned keystore sources are packages within the
`github.com/ThomasShelby4477/pqc-auditor` module. This makes the
certificate-only adapters available to `go install` at a version tag,
where Go rejects local module replacements.
