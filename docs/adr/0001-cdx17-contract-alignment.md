# 0001 CycloneDX 1.7 contract alignment

**Status** Accepted for Milestone 1

## Decision

- Keep normalized algorithm parameters in `CanonicalCrypto`. Store related asset references, algorithm constituent references, and material type in `CorrelatedAsset`. Optional security levels distinguish an unreported category from an explicit level of zero.
- Normalize complete identifiers using the pinned registry variants and enum values. Classify a bare P-256 curve as an unresolved operation. Select `nist/P-256` for `prime256v1` and `secp256r1` because the registry lists these spellings in multiple namespaces. Resolve a bare RSA PKCS#1 v1.5 identifier only when the caller supplies the signing or encryption primitive.
- Emit related-asset roles under certificate, protocol, or related-material properties. Represent algorithm constituents through `dependsOn`. Inventory `X25519MLKEM768` as a `kem` with references to the X25519 and ML-KEM-768 components. Its algorithm family and quantum category are absent when the resolver supplies them as unknown.
- Map bundled inventory to its owner's `provides` and usage evidence to `dependsOn`. An empty parent reference selects the root application. A supplied parent ID describes an owner dependency node and serves as the emitted library component's reference and display name.
- Use component evidence occurrences for location, line, and symbol. Retain the exact source fields as JSON in the occurrence's `additionalContext` string. Sort components by BOM reference and occurrences by location before assigning citation pointers. Attribute observations to sensor components in `metadata.tools.components` and use the recorded observation time.
- Validate the complete CBOM before its first write. Load the 1.7 schema and its three siblings from a local filesystem. The Go validator supports the Draft 7 rules used by the pinned schemas and rejects unfamiliar schema keywords or unresolved references.
- Restrict related crypto material output to the schema-validated material type and relationship metadata. The wire type has no field for material values. Raw identifiers and sensor metadata are excluded from the wire model.

## Milestone 1 deviations

The repository ships `bom-1.7.schema.json` and the two `cryptography-defs` files under their official names. Using these files directly prevents drift between a separate enum list and the BOM schema.

The offline validator compiles the pinned schema graph in-process. This avoids runtime dependency discovery and fails during initialization if a schema revision introduces an unsupported keyword or an unresolved reference.

The validation target checks generated fixtures against the pinned graph and asserts graph semantics and output restrictions that the schemas allow, including legacy fields and material values.
