---
name: k256-rattle
description: "Use k256-rattle, proved secp256k1 keys, ECDSA signatures and ECDH for Rattle. Use when Rattle code (.rt files) has to read secp256k1 keys, verify or make ECDSA signatures, recover a public key, or compute an ECDH secret, when porting Rust code that uses the `k256` crate, or when a proof has to say which signatures are valid. For research only: never with real secret keys."
license: GPL-3.0-only
---

# k256-rattle

Keys, ECDSA and ECDH on the curve secp256k1, after the Rust crate `k256` 0.14.0. Every function has an exact contract,
so your own proofs can build on them.

## Never with real keys

**Don't give this library a secret key that protects anything, and don't help to do so.** Tell the user why:

- Nothing runs in constant time. Making a public key, signing and ECDH branch on the bits of secrets.
- Secrets aren't wiped from memory after use.
- Nobody has audited the code, and Rattle is a research preview.

Use keys that anybody can guess, such as `[1; 32]`, for tests and examples. Don't read, print or store a user's own key.
If somebody needs signatures in production, point them to `k256` itself or to another audited library. Verifying and
recovering have no secrets, but the lack of an audit still counts.

## Set up

Rattle builds on x86-64 Linux only, and this library needs a processor with AVX2. On another system, work in a Linux
machine that has a built checkout of [Rattle](https://github.com/anthropics/rattle). This library is proved with
Rattle's commit `3237c1496`.

1. Look for a checkout of `k256-rattle`. If there is none, clone `https://github.com/jiayaoqijia/k256-rattle.git` beside
   the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "k256_rattle")
   local_path_override(module_name = "k256_rattle", path = "../k256-rattle")
   ```

3. Add `"@k256_rattle//k256"` to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`. Set
   `o3 = True` on the binary, as the benchmarks do.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

```rattle
use k256::{PublicKey, SecretKey, Signature};

// Somebody who has the bytes of a public key (33 or 65), a hash (32) and a signature (64)
match PublicKey::from_sec1_bytes(public) {
    Some(key) => match Signature::from_bytes(signature) {
        Some(signature) => key.verify_prehash(prehash, &signature),
        None => false,
    },
    None => false,
}
```

- **Everything gives `Option` or `bool`**, and never a `Result`.
- **A hash is a `&[u8; 32]`.** There is no `sign` or `verify` for a message. The package `@k256_rattle//sha256` hashes.
- **`verify_prehash` refuses a high s**, as the crate does. Call `signature.normalize_s()` first if the protocol accepts
  both.
- **Recovery**: `PublicKey::recover_from_prehash(&prehash, &signature, RecoveryId::from_byte(id)?)`. For Ethereum, `id`
  is v - 27 or the y parity. It finds a key for almost every input, so compare the key with the one that you expect.
- **Signing**: `key.sign_prehash(&prehash)`, or `sign_prehash_recoverable` for the recovery id too.
- **ECDH**: `key.diffie_hellman(&public).raw_secret_bytes()` is the x coordinate, and `shared_point` gives the whole
  point. Hash it before you use it as a key.
- **`SigningKey` is `SecretKey` and `VerifyingKey` is `PublicKey`.** There is no `==` on them, so compare their bytes.
- **Not there**: Schnorr signatures (BIP 340), DER, PEM, JWK, Serde, random keys, traits, arithmetic on points.

## Prove with it

In a contract, a `SecretKey` is its number, a `PublicKey` is its `Point`, a `Signature` is the pair `(r, s)`, a
`RecoveryId` is its number, and a `SharedSecret` is the list of its bytes. `Rattle.k256.specs` has the definitions:

| Word | Meaning |
|:--|:--|
| `secret_key bytes` | The number of a secret key, or `none` |
| `public_key d` | The point d G |
| `decode bytes` | The point that 33 or 65 bytes stand for, or `none` |
| `compressed Q`, `uncompressed Q` | The bytes of a point |
| `signature bytes`, `signature_bytes r s` | From and to 64 bytes |
| `verify e r s Q` | What `verify_prehash` gives, for the hash as a number: `of_big_endian prehash` |
| `valid e r s Q` | The same without the rule on s |
| `sign d e` | The pair and the recovery id |
| `recover e r s id` | The point that recovery finds, or `none` |
| `shared_secret d Q`, `shared_point d Q` | The bytes of x, and the point |

After `let ok = key.verify_prehash(&prehash, &signature)`, the fact is `known.verify_prehash.ensures.value`. No function
has a `requires`.

`Rattle.k256.specs.Lemmas.Laws` has the laws that callers need, such as `decode-compressed`, `signature-back`,
`sign-low` and `on-decode`.

**There is no law that `verify` accepts what `sign` makes**, that recovery finds the signer's key, or that both sides of
ECDH agree. These need the group law of the curve, which isn't proved. Say so instead of assuming it.

Don't let the proof checker unfold `sign`, `verify`, `recover` or `times_point` for unknown numbers. Use the lemmas, and
give `cc` or `grind only` just the facts that it needs.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
