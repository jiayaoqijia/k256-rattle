# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Each function gives what the definition says, for every input.** The definition is
[`k256/specs/Lib.antt`](k256/specs/Lib.antt), and follows SEC 1 for keys, points, ECDSA, recovery and ECDH, SEC 2 for
the curve, and RFC 6979 for nonces. It rests on the rules for adding points in
[`weierstrass/specs/Lib.antt`](weierstrass/specs/Lib.antt), and on SHA-256 and HMAC as FIPS 180-4 and FIPS 198-1 define
them. The [README](README.md#what-is-proved) has a table of the functions.

**Reading refuses everything that it should**: secret keys that are 0, or N or more, coordinates of P or more, points
off the curve, other first bytes and lengths, and signatures with an r or s of 0, or of N or more. The types keep that:
no program can hold a `PublicKey` that is off the curve.

**Adding, doubling and multiplying stay on the curve.** `weierstrass/specs/Lemmas/Closed.antt` has the proof.

**P and N are primes**, by certificates that the proof checker computes through.

**Nothing panics, and every call ends.** No function asks anything of its caller.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an axiom. None has `unsafe`
  code.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Does the time depend on a secret? | **Yes, it does.** Multiples of points branch on the bits of the secret key and of the nonce |
| Is a secret gone after use? | No. It isn't wiped, and copies may stay on the stack and in registers |
| Is adding points associative, and is k P the sum of k times P? | It is well known, and not proved. The definition says how k P is computed: by doubling and adding along 256 binary digits |
| Has G the order N, and has the curve N points? | The same |
| Does `verify_prehash` accept what `sign_prehash` makes? | It follows from the two facts above. The test checks it for 1,502 signatures |
| Does recovery find the signer's key? | The same |
| Do both sides of ECDH get the same bytes? | The same, for 1,000 pairs of keys |
| Do `public_key`, `shared_point` and signing always have a result? | The same. If one had none, it would give `None`, and that is proved. Signing also gives `None` after 64 refused candidates for the nonce |
| Is it hard to forge a signature or to find a secret key? | That is what people believe of the curve and of SHA-256. The proofs are about what is computed |
| Is the secret key hard to guess? | The caller has to bring it |
| Does the definition say what the standards say? | That is for a reader to judge. The test runs known signatures and Wycheproof's |
| Does it behave as the Rust crate does? | The results are the same in 47,565 cases, but for [keys that start with 05](README.md#what-differs-from-the-rust-crate). The contracts say nothing of the crate |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## Where the definition departs from the standards

- **A low s.** Signing gives N - s if s is above N / 2, and verifying refuses such an s. SEC 1 has neither rule. The
  Rust crate has both.
- **Recovery leaves out step 1.4 of section 4.1.6**, which tests that N times R is infinity. That always holds for a
  curve with N points where N is prime. It also leaves verifying with the key that it found, step 1.6.2, to the caller.
  The Rust crate leaves out both.
- **ECDH gives 32 zeros for infinity**, where step 2 of section 3.3.1 gives an error. It never comes up, for the same
  reason.
- **The search for a nonce ends after 64 candidates.** RFC 6979 has no end.

## What the proofs rest on

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you
  want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check used Bazel's disk cache from earlier builds.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
