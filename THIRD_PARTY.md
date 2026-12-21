# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## evm-rattle

[evm-rattle](https://github.com/jiayaoqijia/evm-rattle/tree/bce29775f6f12dc9f1b207d9915d56b1e7da2fa7) at commit
`bce29775f6f12dc9f1b207d9915d56b1e7da2fa7`, by the same author, under GPL-3.0.

| Files here | From there | Changes |
|:--|:--|:--|
| `word` | `word` | None |
| `field` | `field` | None |
| `weierstrass` | `weierstrass` | `specs/Lemmas/Closed.antt` is new, and `specs/Lemmas.antt` names it |
| `k256/specs/Lib.antt` | `secp256k1/specs/Lib.antt` | The curve, `decompress` and `recovered` are from there. The rest is new |
| `k256/specs/Lemmas/Roots.antt` | `secp256k1/specs/Lemmas/Roots.antt` | None but the names of the imports |
| `k256/src/points.rt`, `recovered_point` in `k256/src/ecdsa.rt` | `secp256k1/src/lib.rt` | Adapted |
| `signed_point` and `has_x` in `k256/src/ecdsa.rt` | `p256/src/lib.rt` | Adapted |
| `k256/proofs/Points.antt`, `k256/proofs/Signatures.antt` | `secp256k1/proofs/Recovery.antt`, `p256/proofs/Signature.antt` | Adapted in part, and the rest is new |

## OpenSSL, by way of openssl-rattle

[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb) at commit
`43cc3746b402e8f8d1c53a0adc402b763df2dcdb`. It follows OpenSSL, copyright The OpenSSL Project Authors, under the [Apache
License 2.0](licenses/openssl/LICENSE). Its changes and proofs are under GPL-3.0-only.

| Files here | From there | Changes |
|:--|:--|:--|
| `sha256` | `crypto/sha256` | None |
| `hmac_sha2` | `crypto/hmac_sha2` | The half for SHA-384 and SHA-512 is left out |

## The Rust crate `k256`

[`k256`](https://github.com/RustCrypto/elliptic-curves/tree/788867b46f04f58304a07316ebcc8c5a0e05fce3/k256) 0.14.0 is
copyright (c) 2020-2024 RustCrypto Developers, under the [Apache License 2.0](licenses/k256/LICENSE-APACHE) or the [MIT
license](licenses/k256/LICENSE-MIT). The names of the types and functions in `k256/src` are the crate's, and so is the
choice that signatures have a low s. The code is new. `tests/oracle` and `bench/rust` depend on the crate, and `cargo`
downloads it.

## Standards

`k256/specs/Lib.antt` and `weierstrass/specs/Lib.antt` write the rules of [SEC 1](https://www.secg.org/sec1-v2.pdf) and
[SEC 2](https://www.secg.org/sec2-v2.pdf), version 2.0, by Certicom Research, and of [RFC
6979](https://www.rfc-editor.org/rfc/rfc6979.html), copyright (c) 2013 IETF Trust and the person identified as the
document author. `sha256` and `hmac_sha2` have the definitions of [FIPS
180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) and [FIPS
198-1](https://csrc.nist.gov/pubs/fips/198-1/final).

## Wycheproof

`tests/oracle` reads the tests of [Wycheproof](https://github.com/C2SP/wycheproof), which are under the Apache License
2.0, from the crate [`wycheproof`](https://crates.io/crates/wycheproof) 0.6.0. `cargo` downloads it, and nothing of it
is in this repository.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
