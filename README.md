<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">k256-rattle</h1>

<p align="center">
  <strong>ECDSA and ECDH on secp256k1, proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/RustCrypto/elliptic-curves/tree/master/k256"><code>k256</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20k256%200.14.0-47%2C565%20cases-blue" alt="tested against k256 0.14.0: 47,565 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20not%20for%20real%20keys-red" alt="status: research, not for real keys" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/elliptic-curves/tree/master/k256"><img src="https://img.shields.io/badge/port%20of-k256-dea584?logo=rust&amp;logoColor=white" alt="port of: k256" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **Nothing here runs in constant time, so never use it with real keys.** Making a public key, signing and ECDH branch
> on the bits of the secret key and of the nonce, and whoever can measure the time may learn them. Secrets also stay in
> memory after use. This is a research project, Rattle is itself a research preview, and nobody has audited this code.
> The interface may change without notice.

> [!IMPORTANT]
> **Tested, and not proved:** that `verify_prehash` accepts what `sign_prehash` makes, that recovery gives back the
> signer's key, that both sides of ECDH get the same bytes, and that `public_key` and signing never give `None`. All of
> these need that the points of the curve are a group of N points, and that is [not proved here](#what-is-not-proved).
> **Missing:** Schnorr signatures (BIP 340), DER, PEM, JWK, Serde, hashing to the curve, random keys, and the traits of
> the Rust crate. See [what is missing](#what-is-missing).

secp256k1 is the curve of Bitcoin and Ethereum. This library reads and writes its keys, signs 32-byte hashes with ECDSA
and the nonces of RFC 6979, verifies signatures, recovers the public key from a signature, and computes the shared
secret of two keys. The contracts say which bytes each function gives, in the words of
[SEC 1](https://www.secg.org/sec1-v2.pdf), and each build proves them.

```rust
use k256::{PublicKey, SecretKey};

// Two secret keys that everybody can guess, so they are none.
let alice = SecretKey::from_bytes(&[1; 32]).unwrap();
let bob = SecretKey::from_bytes(&[2; 32]).unwrap();
let prehash = [3; 32];

let public = alice.public_key().unwrap();
let (signature, id) = alice.sign_prehash_recoverable(&prehash).unwrap();
assert!(public.verify_prehash(&prehash, &signature));
assert!(!public.verify_prehash(&[4; 32], &signature));

// The signature and its recovery id are enough to find the public key.
let found = PublicKey::recover_from_prehash(&prehash, &signature, id).unwrap();
assert!(found.to_sec1_bytes() == public.to_sec1_bytes());

// Both sides of a key exchange get the same bytes.
let ours = alice.diffie_hellman(&bob.public_key().unwrap());
let theirs = bob.diffie_hellman(&public);
assert!(ours.raw_secret_bytes() == theirs.raw_secret_bytes());
```

| Claim | Basis |
|:--|:--|
| Reading a key accepts exactly the bytes that [the definition](k256/specs/Lib.antt) accepts, and every public key is a point of the curve | **Proved**, for all bytes |
| `verify_prehash` accepts exactly the signatures that the definition calls valid, and only those with a low s | **Proved**, for every key, hash and signature |
| Signing gives the r, the low s and the recovery id of the definition, with the nonce of RFC 6979 | **Proved**, for every key and hash |
| Recovery and ECDH give the point and the bytes of the definition | **Proved**, for every input |
| What is signed is valid, and recovery finds its key | **Tested**, not proved |
| The results are those of the Rust crate | **Tested**, in 47,565 cases |
| It is slower than the Rust crate. See [below](#benchmarks) | **Measured**, on one machine |
| The time doesn't depend on a secret | **False.** See [the warning](#k256-rattle) |

**Related work.** The arithmetic here comes from
[evm-rattle](https://github.com/jiayaoqijia/evm-rattle/tree/bce29775f6f12dc9f1b207d9915d56b1e7da2fa7/secp256k1), which
proves recovery on this curve for Ethereum's `ECRECOVER`. Other Rattle projects have other curves:

- [rattle-p384](https://github.com/mikekelly/rattle-p384/tree/86aa436ab98bb17e439175556b90ce2774a7024c) has ECDH and
  ECDSA on P-384, proved against a specification from the standards. It names the two facts about the group of points
  that it leaves open.
- [tls-crypto](https://github.com/olivetty/tls-crypto/tree/55cd79f4668ee1ce337fd3e7248212b181869afe) has ECDH on P-256
  and verifies ECDSA signatures. By its README, memory safety is proved there, and the results are tested.

Outside of Rattle, [HACL*](https://github.com/hacl-star/hacl-star/tree/f557259007db9933442dde10aa995c1b00bd3446/code/k256)
has ECDSA on secp256k1 in F\*, with proofs, and compiles it to C, and
[fiat-crypto](https://github.com/mit-plv/fiat-crypto/tree/88d4884b1206953d47654a6d91b0fab7849a4866) generates the
arithmetic of its field with proofs in Coq. No code here comes from any of these but evm-rattle.

## Features

- **Proved against the standards**: [one file](k256/specs/Lib.antt) defines keys, signatures, nonces, recovery and ECDH,
  with the section numbers of SEC 1 and RFC 6979.
- **The whole way down**: the arithmetic modulo both primes, the formulas for points, SHA-256 and HMAC are proved too,
  with no axiom.
- **Types that keep their promise.** A `SecretKey` is always from 1 to N - 1, a `PublicKey` is always a point of the
  curve, and the r and s of a `Signature` are always from 1 to N - 1.
- **No `panic` and no `unsafe`**, and every call ends.
- **Laws for your own proofs**, such as that reading a key gives back the key that was written.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`. Rattle has no package manager and no binary release, so build its compiler from source first. That takes four
to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)
```

Then get this repository beside it, check every proof, and run the tests:

```bash
git clone https://github.com/jiayaoqijia/k256-rattle.git
cd k256-rattle
bazel build //...
bazel run //example

# Write what the Rust crate does in each case, and compare that with the proved program
cargo run --release --manifest-path tests/oracle/Cargo.toml -- tests/vectors/all.txt
bazel run //tests/vector_test -- $PWD/tests/vectors/all.txt
```

The first build also checks the proofs of Rattle's standard library, which took about half an hour on 8 cores.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "k256_rattle")
local_path_override(module_name = "k256_rattle", path = "../k256-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@k256_rattle//k256",
    ],
    o3 = True,
)
```

No function asks anything of its caller, so a program without contracts of its own needs no proofs.

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. These are parts of the
definition that the contracts rest on, from [`k256/specs/Lib.antt`](k256/specs/Lib.antt). A hash e is a number,
`over n a b` is a / b modulo n, and `times_point k P` is k P:

```
public_key d = proper (times_point d G)

signed_point e r s Q = add curve (times_point (over n e s) G) (times_point (over n r s) Q)

valid e r s Q = in_range r && in_range s && has_x (signed_point e r s Q) r

verify e r s Q = not (is_high s) && valid e r s Q

sign_with d e k =
  let R = times_point k G in
  let r = x_of R % n in
  let s = over n (plus n e (times n r d)) k in
  cond (ltb 0 r && ltb 0 s)
    (some ((r, normalized s),
      cond (is_high s) (1 - y_of R % 2) (y_of R % 2) + cond (ltb (x_of R) n) 0 2))
    none

shared_secret d Q = big_endian 32 (x_of (times_point d Q))
```

```mermaid
flowchart LR
    src["<b>k256/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>k256/specs</b><br/>what SEC 1 and RFC 6979 say"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>k256/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `SecretKey::from_bytes` | The number that the bytes spell, or `None` for 0 and for N or more |
| `public_key`, `verifying_key` | The point d G, or `None` if that were infinity |
| `PublicKey::from_sec1_bytes` | The point of SEC 1, section 2.3.4, from 33 or 65 bytes. `None` for other lengths and first bytes, for coordinates of P or more, and for points off the curve |
| `to_sec1_bytes`, `to_uncompressed_bytes` | The bytes of section 2.3.3 |
| `Signature::from_bytes`, `from_slice`, `to_bytes`, `r_bytes`, `s_bytes` | r and s in 32 bytes each, or `None` if one of them is 0, or N or more, or if a slice hasn't 64 bytes |
| `is_high`, `normalize_s` | Whether s is above N / 2, and the signature with N - s in that case |
| `sign_prehash_recoverable`, `sign_prehash` | Section 4.1.3 with the k of RFC 6979, section 3.2, and then the low s |
| `verify_prehash` | `true` exactly if section 4.1.4 accepts the signature and s is low |
| `recover_from_prehash` | The point of section 4.1.6 for the R that the recovery id names |
| `diffie_hellman`, `shared_point` | The x of d Q as in section 3.3.1, and d Q itself |
| `RecoveryId::new`, `from_byte`, `to_byte`, `is_y_odd`, `is_x_reduced` | A number below 4, and its two bits |

The files in [`k256/specs/Lemmas`](k256/specs/Lemmas) have laws for callers:

| Lemma | Says |
|:--|:--|
| `Laws.on-times`, `on-public_key`, `on-recover`, `on-decode` and others | These points are on the curve |
| `Laws.decode-compressed`, `Laws.decode-uncompressed` | Reading what was written gives the same point |
| `Laws.signature-back` | The same for signatures |
| `Laws.sign-low` | What signing makes has a low s |
| `Roots.decompress-finds` | Each point of the curve is found from its x and the last bit of its y |

[`example`](example) signs a hash and verifies the bytes, with a contract for the part that verifies.

### What is not proved

The definition computes k P by doubling and adding along the 256 binary digits of k, and the code does the same. That
this is P + … + P holds because adding points is associative. **Associativity is well known, and not proved here**, and
neither is it proved that G has the order N. These follow from the two, so they are only tested:

- `verify_prehash` accepts what `sign_prehash` makes.
- `recover_from_prehash` gives the signer's key for the recovery id that comes with the signature.
- `diffie_hellman` gives both sides the same bytes.
- `public_key`, `shared_point` and signing never give `None`. Signing would also give `None` after 64 candidates for k
  that are out of range. One in about 2^128 is.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: [`k256/specs/Lib.antt`](k256/specs/Lib.antt), the rules for points in
  [`weierstrass/specs/Lib.antt`](weierstrass/specs/Lib.antt), the definitions of [SHA-256](sha256/specs/Fips.antt) and
  [HMAC](hmac_sha2/specs/Fips.antt), and the contracts in [`k256/src`](k256/src).
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how hard it is to forge a signature or to find a secret key. [SOUNDNESS.md](SOUNDNESS.md)
has the whole list.

## What it took

| Lines, without comments and blank ones | Code | Contracts and definitions | Proofs |
|:--|--:|--:|--:|
| `k256` | 416 | 212 | 779 |
| `word`, `field` and `weierstrass`, from evm-rattle | 1,215 | 417 | 3,491 |
| `sha256` and `hmac_sha2`, from openssl-rattle | 299 | 209 | 1,102 |

Most of the arithmetic was proved already, in evm-rattle and openssl-rattle. New here are the definitions of keys,
signatures, nonces and ECDH, their code, and the proof that the operations on points stay on the curve.

## Design

```mermaid
flowchart TB
    api["keys, signatures, recovery, ECDH<br/><code>k256</code>"]
    mac["HMAC-SHA-256, for the nonces<br/><code>hmac_sha2</code>, <code>sha256</code>"]
    point["points and their multiples<br/><code>weierstrass</code>"]
    field["numbers modulo P and modulo N<br/><code>field</code>"]
    word["numbers of 256 bits<br/><code>word</code>"]
    api --> mac
    api --> point
    point --> field
    field --> word
    classDef part fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    class api,mac,point,field,word part
```

- **Numbers** have four limbs of 64 bits, in Montgomery's form. The same code serves both primes.
- **Points** are in Jacobian coordinates, so only the end of a multiple needs an inverse.
- **Multiples** go through the binary digits with one doubling for each, as the definition does. Windows, one pass for
  both multiples or the curve's endomorphism would be faster, but proving them right needs the group law.
- **Inverses and square roots** are powers, by Fermat's little theorem. That P and N are primes is proved.

## API

`SecretKey` has `from_bytes`, `to_bytes`, `public_key`, `verifying_key`, `sign_prehash`, `sign_prehash_recoverable`,
`diffie_hellman` and `shared_point`. `PublicKey` has `from_sec1_bytes`, `to_sec1_bytes`, `to_uncompressed_bytes`,
`verify_prehash` and `recover_from_prehash`. `Signature` has `from_bytes`, `from_slice`, `to_bytes`, `r_bytes`,
`s_bytes`, `is_high` and `normalize_s`. `RecoveryId` has `new`, `from_byte`, `to_byte`, `is_y_odd` and `is_x_reduced`,
and `SharedSecret` has `raw_secret_bytes`. `SigningKey` and `VerifyingKey` are other names for `SecretKey` and
`PublicKey`.

Three things that this library does as the Rust crate does, and that can surprise:

- **`verify_prehash` refuses a high s**, which plain ECDSA and Wycheproof's tests accept. Call `normalize_s` first if
  you have to take such signatures.
- **`recover_from_prehash` doesn't say that anybody signed.** It finds a key for almost every signature and hash.
  Compare the key with the one that you expect.
- **The shared secret is a plain x coordinate.** Hash it before you use it as a key.

### What differs from the Rust crate

- `PublicKey::from_sec1_bytes` refuses 33 bytes that start with 05. The crate reads them as a "compact" point, which
  SEC 1 doesn't have.
- Functions give `Option` or `bool` where the crate gives a `Result`, since its error says nothing more. `public_key`,
  `verifying_key` and signing give an `Option` too, because it isn't proved that they always have a result.
- A hash has exactly 32 bytes. The crate also takes other lengths.
- `shared_point` has no function of its own in the crate, where a point can be multiplied.
- There are no traits, and no `==` on keys and signatures. Compare their bytes.
- Secrets aren't wiped from memory, and nothing runs in constant time. The crate does take care of both.

### What is missing

- **Schnorr signatures** (BIP 340).
- **DER, PEM, PKCS #8, JWK and Serde.**
- **Hashing**: `sign` and `verify` for a message. Hash it yourself, for example with the package [`sha256`](sha256).
- **Random keys**, and hashing to the curve.
- **Arithmetic on points and scalars** as a public interface.
- A `no_std` build, and other systems than x86-64 Linux.

## Use it with an AI model

[`skills/k256-rattle`](skills/k256-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. It also tells it to keep real keys away. In Claude Code:

```
/plugin marketplace add jiayaoqijia/k256-rattle
/plugin install k256-rattle@k256-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/k256-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Read a public key, a hash and a signature from three files, and prove that the program prints "valid" only if `verify`
> is true for them.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`k256/src`](k256/src) | The code with its contracts |
| [`k256/specs`](k256/specs) | The definition, and laws for callers |
| [`k256/proofs`](k256/proofs) | The proofs |
| [`word`](word), [`field`](field), [`weierstrass`](weierstrass) | Numbers of 256 bits, arithmetic modulo a prime, and points, from [evm-rattle](https://github.com/jiayaoqijia/evm-rattle) |
| [`sha256`](sha256), [`hmac_sha2`](hmac_sha2) | The hash and the MAC for the nonces, from [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle) |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes what the Rust crate does in each case |
| [`tests/vector_test`](tests/vector_test) | The proved program that compares its own results with that |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The proved program does the same as the Rust crate 0.14.0 in all of 47,565 cases, but for keys that start with 05, which
it has to refuse. In 14,323 cases it verifies a signature, and 4,481 of those are valid. The cases are:

- 623 secret keys, among them all numbers within 20 of 0, N and P
- 5,770 public keys: each first byte, each length up to 70, coordinates near 0 and P, points off the curve, and random
  ones
- 1,502 signatures to make, with secret keys and hashes near 0 and N among them. One is the known signature of "Satoshi
  Nakamoto" by the key 1, a common test of RFC 6979 on this curve. Each is verified too, also with a high s and
  with one wrong bit in the signature, the hash or the key
- 19,236 keys to recover, with all four recovery ids. 990 of them are valid signatures whose point has an x of N or more
- signatures whose r or s is at an end of its range, or whose point needs a doubling or is infinity
- 2,000 random shared secrets, from both sides, with the whole point
- the tests of [Wycheproof](https://github.com/C2SP/wycheproof) for ECDSA with SHA-256 and SHA-512 in the form of 64
  bytes, and for ECDH: 554 signatures and 496 shared secrets. 256 more shared secrets are about ASN.1 and left out

While it writes the answers, the Rust program also checks the crate against Wycheproof's own results, after
`normalize_s`. The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Thirty-three planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

**Keys**

- the secret key 0 is accepted
- a secret key of N or more is accepted, if it is below P
- the public key is that of d - 1
- a point off the curve is accepted
- a y of P or more is accepted
- an x of P or more is accepted in 33 bytes
- a first byte of 05 is accepted
- more than 33 bytes are accepted
- reading takes the other one of the two y
- reading doesn't check that the square root is one
- writing takes the first byte from x and not from y
- writing swaps x and y

**Signatures**

- an r of 0 is accepted
- an s of N is accepted
- the s right at N / 2 counts as high
- `normalize_s` changes nothing
- a recovery id of 4 is accepted

**Signing**

- signing leaves s high
- the recovery id stays when s becomes low
- the recovery id adds 1 and not 2 for an x of N or more
- the hash is reduced by P and not by N for the nonce
- the nonce doesn't depend on the hash, which would give the secret key away after two signatures
- the second key of RFC 6979 is made with the byte 00 and not 01
- the next key is made from the wrong value after a refused candidate
- a candidate of N or more is used

**Verifying, recovery and ECDH**

- verifying accepts a high s
- verifying swaps the hash and r
- verifying doesn't reduce the x of the point modulo N
- recovery uses e and not -e
- recovery ignores that r + N is 2^256 or more
- recovery always takes the point with an even y
- the shared secret is that of the secret key 2
- the shared secret is y and not x

Some proofs name the steps of the code, so a build also refuses a harmless change that gives a step another name. No
bug above counts for that alone: each log shows a value that differs or a goal of a contract that stays open. Twelve
first tries were refused only over a name, or partly, so those bugs were planted again in another way.

</details>

## Benchmarks

The time for one call, with 32 random keys and hashes, and the lower the better. `Rust` is `k256` 0.14.0, compiled by
rustc 1.97 with LTO. Rattle always assumes a processor with AVX2, and the last column lets rustc assume it too.

| | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| Public key from a secret key | 160.57 µs | 39.18 µs | **37.93 µs** |
| Public key from 33 bytes | 10.43 µs | 8.09 µs | **7.91 µs** |
| `sign_prehash_recoverable` | 178.61 µs | 59.77 µs | **58.05 µs** |
| `verify_prehash` | 322.15 µs | 94.52 µs | **94.24 µs** |
| `recover_from_prehash` | 332.30 µs | 105.18 µs | **102.91 µs** |
| `diffie_hellman` | 160.82 µs | 73.30 µs | **72.14 µs** |

This library is slower in every row: 2 to 4 times for everything that multiplies a point. The Rust crate splits each
number in two halves with the curve's endomorphism, and takes several digits at a time. This library goes through one
binary digit after the other, because that is what is proved. The Rust crate also runs in constant time where it handles
secrets, and this library doesn't.

These are the best of 15 runs on a cloud machine (Intel Xeon at 2.2 GHz) that others were using at the same time.
`bazel run //bench` and `cargo run --release` in `bench/rust` time the same steps.

## FAQ

### Is it ready for production?

No. Nothing runs in constant time, so don't give it a secret key that protects anything. Rattle is a research preview,
and this code has had no security audit and has no users yet.

### May I use it to verify only?

Verifying and recovering have no secrets, so the warning about time doesn't apply. The other one does: nobody has
audited this code.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `k256` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the definition in `k256/specs/Lib.antt` and the contracts in `k256/src`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //k256:k256.dev` is faster than a build and lists the goals that
are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/k256-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

k256-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change and
share it. If you distribute a program that contains it, that program has to be under a compatible license, with its
source.

- The names of the types and functions are those of [`k256`](https://github.com/RustCrypto/elliptic-curves), by the
  RustCrypto developers, which is under the Apache License 2.0 or the MIT license. They have no part in this port, and
  don't endorse it.
- `word`, `field`, `weierstrass` and parts of `k256` are from
  [evm-rattle](https://github.com/jiayaoqijia/evm-rattle/tree/bce29775f6f12dc9f1b207d9915d56b1e7da2fa7) at commit
  `bce2977`.
- `sha256` and `hmac_sha2` are from
  [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb) at
  commit `43cc374`, and follow OpenSSL.

[THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where. The layout of this page follows
[mlkem-native](https://github.com/pq-code-package/mlkem-native) and [ETH2030](https://github.com/alt-research/eth2030).
