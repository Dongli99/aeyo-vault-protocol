# External anchors

Test data that other people wrote, vendored unchanged except where a row says otherwise, so that the sealing code's
primitives are held to something this repo did not author. `tests/anchors.rs` runs all of it. Each file keeps the
licence notice of the repository it came from, beside it.

| File | Source | Commit | Licence |
|---|---|---|---|
| `rfc9180-appendix-a.json` | `cfrg/draft-irtf-cfrg-hpke`, `test-vectors.json`: RFC 9180 Appendix A | `5f503c564da00b0687b3de75f1dfbdfc4079ad31` | `LICENSE.rfc9180-draft-repo` (the IETF Trust's terms for RFC text) |
| `x25519_test.json` | `C2SP/wycheproof`, `testvectors_v1/x25519_test.json` | `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` | `LICENSE.wycheproof`, Apache-2.0 |
| `ecdsa_secp256r1_sha256_p1363_test.json` | `C2SP/wycheproof`, `testvectors_v1/` | the same | the same |
| `chacha20_poly1305_test.json` | `C2SP/wycheproof`, `testvectors_v1/` | the same | the same |
| `hkdf_sha256_test.json` | `C2SP/wycheproof`, `testvectors_v1/` | the same | the same |
| `ed25519_test.json` | `C2SP/wycheproof`, `testvectors_v1/` (an extra, beyond the edge cases below) | the same | the same |
| `ed25519-speccheck-cases.json` | `novifinancial/ed25519-speccheck`, `cases.json`: Chalkias, Garillot and Nikolaenko, *Taming the many EdDSAs* (SSR 2020) | `65519336fda78a3d016e947df6d82848aca0c9da` | `LICENSE.ed25519-speccheck`, Apache-2.0 |

**`rfc9180-appendix-a.json` is filtered:** of the file's 128 entries, only the two for this protocol's suite (KEM
`0x0020`, KDF `0x0001`, AEAD `0x0003`) in base mode (0) and PSK mode (1) are kept, each entry whole.

**The twelve Ed25519 cases** are the paper's condition table. Their verdicts under the protocol's rule (SPEC.md §4.5)
are in `tests/anchors.rs` (`EDGE_CASES`) and match libsodium's released rule: only case 3 is accepted.

| # | S | A | R | Verdict under the rule |
|---|---|---|---|---|
| 0 | 0 | small order | small order | refused: A is of small order |
| 1 | 0 < S < L | small order | mixed | refused: A is of small order |
| 2 | 0 < S < L | mixed | small order | refused: R is of small order |
| 3 | 0 < S < L | mixed | mixed | **accepted** |
| 4 | 0 < S < L | mixed | mixed | refused: the cofactorless equation fails |
| 5 | 0 < S < L | mixed | order L | refused: the cofactorless equation fails |
| 6 | S > L | order L | order L | refused: S ≥ L |
| 7 | S ≫ L | order L | order L | refused: S ≥ L |
| 8 | 0 < S < L | mixed | non-canonical small order | refused: R is not canonical |
| 9 | 0 < S < L | mixed | non-canonical small order | refused: R is not canonical |
| 10 | 0 < S < L | non-canonical small order | mixed | refused: A is not canonical |
| 11 | 0 < S < L | non-canonical small order | mixed | refused: A is not canonical |

**Where the spec's layer refuses what the primitive accepts, by design** (the primitive matches its anchor and the
spec's check sits on top; neither is bent to the other):

- **X25519:** RFC 7748 §5 takes any 32 bytes, masks the top bit and reduces `u` mod `p`; Wycheproof lists
  non-canonical and low-order `u` as `acceptable`, and the primitive computes the shared secret for all 518 cases.
  §4.4 refuses a key with the top bit set, `u ≥ p`, or `u` of low order as a device's key.
- **ECDSA P-256:** FIPS 186-5 accepts a signature whether `s` is high or low; 70 of Wycheproof's 173 valid signatures
  are high-S. §4.5 refuses a high-S signature in a log entry, and accepts it in a batch.
- **Ed25519:** RFC 8032 §5.1.7 allows two equations and takes any point; `ring` accepts cases 0 to 3 and 11 of the
  paper (`tests/ed25519_ring.rs`), and of the 29 signatures Wycheproof's `ed25519_test.json` marks `acceptable`, §4.5 refuses 8.
