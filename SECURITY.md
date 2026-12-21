# Security

**Don't use this with real keys, and not in production.** Nothing in it runs in constant time. It is a research project,
nobody has audited it, and only the newest commit on `main` gets fixes.

## Report a bug

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/k256-rattle/security/advisories/new),
and not in a public issue. Say which commit you used, and give the input or the code that shows the bug. Never send a
secret key that is in use.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside an array.
- A result that breaks a function's contract.
- A key or a signature that the Rust crate accepts and this library refuses, or the other way round, if the
  [README](README.md#what-differs-from-the-rust-crate) doesn't name it.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.
- A definition that doesn't say what SEC 1, SEC 2, RFC 6979, FIPS 180-4 or FIPS 198-1 says, where it names no
  difference.

These are known, so they need no report:

- Making a public key, signing and ECDH take a time that depends on the secret key, and so does the nonce of a
  signature. The source branches on their bits.
- No secret is wiped from memory.
- `recover_from_prehash` finds a key for almost every signature and hash. It doesn't say that anybody signed.
- A program can end because it has no stack or heap left.

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
