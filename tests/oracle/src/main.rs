// Copyright 2026 The k256-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes what the Rust crate `k256` 0.14.0 does with many inputs, for the vector test.
//!
//! It takes the path of the file, and creates the folder if need be. Each line is one case, and its words are
//! separated by spaces. Bytes are in hex, and `-` stands for none. A result is `=` with bytes after it, or `!` for a
//! refusal:
//!
//! - `K secret result`: reading a secret key, and then its public key in 33 bytes and in 65.
//! - `D bytes result`: reading a public key from SEC 1 bytes, and then the same two.
//! - `S secret hash signature id`: signing, with the recovery id.
//! - `V public hash signature result`: reading the key and the signature, and verifying: `=01`, `=00` or `!`.
//! - `R hash signature id result`: recovering a public key, in 33 bytes.
//! - `N signature result`: reading a signature, and then the one with a low s.
//! - `E secret public result`: the shared secret, and then the shared point in 33 bytes.
//!
//! It checks on the way that what is signed verifies and recovers its key, and that each answer in Wycheproof is the
//! crate's. For one kind of input the port differs on purpose: the crate also reads 33 bytes that start with 05, which
//! SEC 1 doesn't have. Those lines say `!`, and this program checks that the crate accepts some of them.

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, SecretKey, U256};
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write;
use std::path::Path;
use wycheproof::{ecdh, ecdsa, TestResult};

const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
const PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];
/// With y = 1, this is a point of the curve.
const X_OF_SMALL_Y: [u8; 32] = [
    0x1f, 0xe1, 0xe5, 0xef, 0x3f, 0xce, 0xb5, 0xc1, 0x35, 0xab, 0x77, 0x41, 0x33, 0x3c, 0xe5, 0xa6, 0xe8, 0x0d, 0x68,
    0x16, 0x76, 0x53, 0xf6, 0xb2, 0xb2, 0x4b, 0xcb, 0xcf, 0xaa, 0xaf, 0xf5, 0x07,
];

/// Numbers that are the same in every run (SplitMix64).
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }

    fn scalar(&mut self) -> Scalar {
        number(&self.bytes())
    }

    /// Mostly random, and now and then near 0 or the order
    fn secret(&mut self) -> Scalar {
        match self.below(16) {
            0 => Scalar::from(1 + self.next() % 8),
            1 => -Scalar::from(1 + self.next() % 8),
            _ => self.scalar(),
        }
    }

    fn hash(&mut self) -> [u8; 32] {
        match self.below(16) {
            0 => [0; 32],
            1 => [255; 32],
            2 => near(&ORDER, self.below(9) as i32 - 4),
            _ => self.bytes(),
        }
    }
}

/// 32 bytes as a number modulo the order
fn number(bytes: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(bytes))
}

/// This number with a small one added, modulo 2^256
fn near(bytes: &[u8; 32], by: i32) -> [u8; 32] {
    let mut result = *bytes;
    let mut carry = by;
    for byte in result.iter_mut().rev() {
        let sum = i32::from(*byte) + carry;
        *byte = sum.rem_euclid(256) as u8;
        carry = sum.div_euclid(256);
    }
    result
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn both_forms(key: &PublicKey) -> String {
    format!("={}{}", hex(key.to_sec1_point(true).as_bytes()), hex(key.to_sec1_point(false).as_bytes()))
}

fn joined(r: &[u8], s: &[u8]) -> Vec<u8> {
    [r, s].concat()
}

/// The bytes of r and s, which may be 0
fn pair(r: &Scalar, s: &Scalar) -> Vec<u8> {
    joined(&r.to_repr(), &s.to_repr())
}

#[derive(Default)]
struct Cases {
    text: String,
    count: usize,
    valid: usize,
}

impl Cases {
    fn add(&mut self, line: String) {
        self.text.push_str(&line);
        self.text.push('\n');
        self.count += 1;
    }

    fn secret(&mut self, bytes: &[u8; 32]) {
        let result = SecretKey::from_slice(bytes).map_or("!".to_string(), |key| both_forms(&key.public_key()));
        self.add(format!("K {} {result}", hex(bytes)));
    }

    /// Whether the crate accepts it
    fn public(&mut self, bytes: &[u8]) -> bool {
        let key = PublicKey::from_sec1_bytes(bytes);
        let accepted = key.is_ok();
        let result = match key {
            Ok(key) if bytes[0] != 5 => both_forms(&key),
            _ => "!".to_string(),
        };
        self.add(format!("D {} {result}", hex(bytes)));
        accepted
    }

    fn sign(&mut self, secret: &Scalar, hash: &[u8; 32]) -> (Signature, RecoveryId) {
        let key = SigningKey::from_slice(&secret.to_repr()).unwrap();
        let (signature, id) = key.sign_prehash_recoverable(hash);
        key.verifying_key().verify_prehash(hash, &signature).unwrap();
        assert_eq!(&VerifyingKey::recover_from_prehash(hash, &signature, id).unwrap(), key.verifying_key());
        self.add(format!(
            "S {} {} {} {}", hex(&secret.to_repr()), hex(hash), hex(&signature.to_bytes()), id.to_byte()
        ));
        (signature, id)
    }

    /// Whether the crate accepts it
    fn verify(&mut self, public: &[u8], hash: &[u8; 32], signature: &[u8]) -> bool {
        let result = match (VerifyingKey::from_sec1_bytes(public), Signature::from_slice(signature)) {
            (Ok(key), Ok(signature)) => {
                if key.verify_prehash(hash, &signature).is_ok() { "=01" } else { "=00" }
            }
            _ => "!",
        };
        self.add(format!("V {} {} {} {result}", hex(public), hex(hash), hex(signature)));
        self.valid += (result == "=01") as usize;
        result == "=01"
    }

    fn recover(&mut self, hash: &[u8; 32], signature: &[u8], id: u8) -> Option<VerifyingKey> {
        let found = Signature::from_slice(signature)
            .ok()
            .and_then(|it| VerifyingKey::recover_from_prehash(hash, &it, RecoveryId::from_byte(id).unwrap()).ok());
        let result = found.as_ref().map_or("!".to_string(), |key| format!("={}", hex(&key.to_sec1_bytes())));
        self.add(format!("R {} {} {id} {result}", hex(hash), hex(signature)));
        found
    }

    fn normalize(&mut self, signature: &[u8]) {
        let result = Signature::from_slice(signature)
            .map_or("!".to_string(), |it| format!("={}", hex(&it.normalize_s().to_bytes())));
        self.add(format!("N {} {result}", hex(signature)));
    }

    fn exchange(&mut self, secret: &[u8; 32], public: &[u8]) -> Option<Vec<u8>> {
        let (Ok(key), Ok(other)) = (SecretKey::from_slice(secret), PublicKey::from_sec1_bytes(public)) else {
            self.add(format!("E {} {} !", hex(secret), hex(public)));
            return None;
        };
        let shared = key.diffie_hellman(&other).raw_secret_bytes().to_vec();
        let point = other.to_projective() * *key.to_nonzero_scalar();
        let point = PublicKey::from_affine(point.to_affine()).unwrap().to_sec1_bytes();
        self.add(format!("E {} {} ={}{}", hex(secret), hex(public), hex(&shared), hex(&point)));
        Some(shared)
    }
}

fn point_of(k: &Scalar) -> Vec<u8> {
    PublicKey::from_affine((ProjectivePoint::GENERATOR * k).to_affine()).unwrap().to_sec1_bytes().to_vec()
}

fn keys(cases: &mut Cases, numbers: &mut Numbers) {
    for base in [[0; 32], ORDER, PRIME] {
        for by in -20..=20 {
            cases.secret(&near(&base, by));
        }
    }
    for _ in 0..500 {
        cases.secret(&numbers.bytes());
    }
    // Every first byte, and every length up to 70
    let good = SecretKey::from_slice(&numbers.bytes::<32>()).unwrap().public_key();
    let whole = good.to_sec1_point(false).as_bytes().to_vec();
    let short = good.to_sec1_point(true).as_bytes().to_vec();
    let mut compact = 0;
    for first in 0..=255 {
        for bytes in [&whole, &short] {
            let mut bytes = bytes.clone();
            bytes[0] = first;
            cases.public(&bytes);
        }
    }
    for length in 0..=70 {
        for first in [0, 2, 3, 4] {
            let mut bytes: Vec<u8> = whole.iter().copied().cycle().take(length).collect();
            if length > 0 {
                bytes[0] = first;
            }
            cases.public(&bytes);
        }
    }
    // Coordinates near 0 and p: x = 1 is on the curve, and p + 1 would be the same point.
    for base in [[0; 32], PRIME] {
        for by in -40..=40 {
            let x = near(&base, by);
            for first in [2, 3, 5] {
                let taken = cases.public(&[&[first][..], &x].concat());
                compact += (first == 5 && taken) as usize;
            }
            for y in [[0; 32], near(&PRIME, 1), x] {
                cases.public(&[&[4][..], &x, &y].concat());
            }
        }
    }
    assert!(compact > 0);
    // A point whose y is small, and the same with p added to the y
    for y in [near(&[0; 32], 1), near(&PRIME, 1)] {
        let accepted = cases.public(&[&[4][..], &X_OF_SMALL_Y, &y].concat());
        assert_eq!(accepted, y[0] == 0);
    }
    // Random ones
    for _ in 0..1000 {
        let x: [u8; 32] = numbers.bytes();
        for first in [2, 3] {
            cases.public(&[&[first][..], &x].concat());
        }
        let key = SecretKey::from_slice(&numbers.bytes::<32>()).unwrap().public_key();
        let mut bytes = key.to_sec1_point(false).as_bytes().to_vec();
        cases.public(&bytes);
        let at = 1 + numbers.below(64);
        bytes[at] ^= 1 << numbers.below(8);
        cases.public(&bytes);
    }
}

fn signatures(cases: &mut Cases, numbers: &mut Numbers) {
    for _ in 0..1500 {
        let (d, hash) = (numbers.secret(), numbers.hash());
        let public = point_of(&d);
        let (signature, id) = cases.sign(&d, &hash);
        let bytes = signature.to_bytes().to_vec();
        let (r, s) = signature.split_scalars();
        assert!(cases.verify(&public, &hash, &bytes));
        // With a high s
        let high = pair(&r, &-*s);
        assert!(!cases.verify(&public, &hash, &high));
        cases.normalize(&bytes);
        cases.normalize(&high);
        // With one wrong bit in the signature, in the hash and in the key
        let mut wrong = bytes.clone();
        wrong[numbers.below(64)] ^= 1 << numbers.below(8);
        cases.verify(&public, &hash, &wrong);
        let mut other = hash;
        other[numbers.below(32)] ^= 1 << numbers.below(8);
        cases.verify(&public, &other, &bytes);
        let mut key = public.clone();
        key[numbers.below(33)] ^= 1;
        cases.verify(&key, &hash, &bytes);
        for id in 0..4 {
            cases.recover(&hash, &bytes, id);
        }
        cases.recover(&hash, &high, id.to_byte() ^ 1);
        cases.recover(&hash, &wrong, id.to_byte());
    }
    // r and s at the ends of their range, and other lengths
    let (public, hash) = (point_of(&numbers.scalar()), numbers.bytes());
    let edges: Vec<[u8; 32]> = [[0; 32], ORDER, PRIME]
        .iter()
        .flat_map(|base| (-2..=2).map(|by| near(base, by)))
        .chain((-3..=3).map(half_order))
        .collect();
    for r in &edges {
        for s in &edges {
            let bytes = joined(r, s);
            cases.normalize(&bytes);
            cases.verify(&public, &hash, &bytes);
            for id in 0..4 {
                cases.recover(&hash, &bytes, id);
            }
        }
    }
    for length in 0..=130 {
        let bytes: Vec<u8> = (0..length).map(|_| 1 + (numbers.next() % 100) as u8).collect();
        cases.normalize(&bytes);
        cases.verify(&public, &hash, &bytes);
    }
}

/// Half of the order, rounded down, and numbers near it
fn half_order(by: i32) -> [u8; 32] {
    let mut half = [0; 32];
    let mut bit = 0;
    for (to, from) in half.iter_mut().zip(ORDER) {
        *to = from >> 1 | bit << 7;
        bit = from & 1;
    }
    near(&half, by)
}

/// Signatures that are chosen so that adding (e / s) G and (r / s) Q takes a special case
fn special(cases: &mut Cases, numbers: &mut Numbers) {
    let (mut wrapped, mut doubled) = (0, 0);
    for _ in 0..300 {
        // Two points that are the same: with e = r d, and R = k G for s = 2 r d / k
        let (d, k) = (numbers.scalar(), numbers.scalar());
        let r = number(&(ProjectivePoint::GENERATOR * k).to_affine().x().into());
        let e = r * d;
        let s = (e + e) * k.invert().unwrap();
        let hash: [u8; 32] = e.to_repr().into();
        for s in [s, -s] {
            doubled += cases.verify(&point_of(&d), &hash, &pair(&r, &s)) as usize;
        }
        // Two points that are opposite: with e = - r d, so that R is infinity
        let hash: [u8; 32] = (-e).to_repr().into();
        assert!(!cases.verify(&point_of(&d), &hash, &pair(&r, &s)));
        cases.recover(&hash, &pair(&r, &s), 0);
        // One of the two is infinity: e = 0
        cases.verify(&point_of(&d), &[0; 32], &pair(&r, &(r * d * k.invert().unwrap())));
        cases.verify(&point_of(&d), &ORDER, &pair(&r, &-(r * d * k.invert().unwrap())));
    }
    for _ in 0..1000 {
        // An r that stands for the point with x = r + n, too
        let mut r = [0; 32];
        r[16..].copy_from_slice(&numbers.bytes::<16>());
        let s = numbers.scalar();
        let hash = numbers.hash();
        for s in [s, -s] {
            let bytes = joined(&r, &s.to_repr());
            for id in 0..4 {
                if let Some(key) = cases.recover(&hash, &bytes, id) {
                    let valid = cases.verify(&key.to_sec1_bytes(), &hash, &bytes);
                    wrapped += (valid && id > 1) as usize;
                }
            }
        }
    }
    assert!(wrapped > 100 && doubled == 300);
    println!("{wrapped} valid signatures whose point has an x of n or more");
}

fn exchanges(cases: &mut Cases, numbers: &mut Numbers) {
    for _ in 0..1000 {
        let (a, b) = (numbers.secret(), numbers.secret());
        let one = cases.exchange(&a.to_repr().into(), &point_of(&b));
        let two = cases.exchange(&b.to_repr().into(), &point_of(&a));
        assert!(one == two && one.is_some());
    }
}

fn of_wycheproof(cases: &mut Cases) {
    let (mut signed, mut shared, mut refused, mut left_out) = (0, 0, 0, 0);
    for name in [ecdsa::TestName::EcdsaSecp256k1Sha256P1363, ecdsa::TestName::EcdsaSecp256k1Sha512P1363] {
        for group in ecdsa::TestSet::load(name).unwrap().test_groups {
            let public: &[u8] = group.key.key.as_ref();
            for test in group.tests {
                let hash: [u8; 32] = match name {
                    ecdsa::TestName::EcdsaSecp256k1Sha256P1363 => Sha256::digest(&*test.msg).into(),
                    _ => Sha512::digest(&*test.msg)[..32].try_into().unwrap(),
                };
                let plain = cases.verify(public, &hash, &test.sig);
                // Wycheproof takes a high s, so ask again with the low one.
                let low = Signature::from_slice(&test.sig).map(|it| it.normalize_s().to_bytes().to_vec());
                let accepted = match low {
                    Ok(low) => plain || cases.verify(public, &hash, &low),
                    Err(_) => false,
                };
                assert_eq!(accepted, test.result != TestResult::Invalid, "{}", test.comment);
                signed += 1;
            }
        }
    }
    // What comes before the point in a key of this curve, for its two lengths
    let start = |rest: usize| {
        let mut bytes = vec![0x30, rest as u8 + 21];
        bytes.extend([0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04]);
        bytes.extend([0x00, 0x0a, 0x03, rest as u8 + 1, 0x00]);
        bytes
    };
    for group in ecdh::TestSet::load(ecdh::TestName::EcdhSecp256k1).unwrap().test_groups {
        for test in group.tests {
            let public = &*test.public_key;
            let point = [33, 65].iter().find_map(|rest| {
                public.strip_prefix(&start(*rest)[..]).filter(|it| it.len() == *rest)
            });
            let Some(point) = point else {
                left_out += 1;
                continue;
            };
            let mut secret = [0; 32];
            let digits: Vec<u8> = test.private_key.iter().copied().skip_while(|it| *it == 0).collect();
            secret[32 - digits.len()..].copy_from_slice(&digits);
            let found = cases.exchange(&secret, point);
            match test.result {
                TestResult::Invalid => assert_eq!(found, None, "{}", test.comment),
                // Such a key may be refused. One of them isn't on the curve.
                TestResult::Acceptable if found.is_none() => refused += 1,
                _ => assert_eq!(found.as_deref(), Some(test.shared_secret.as_slice()), "{}", test.comment),
            }
            shared += 1;
        }
    }
    println!("Wycheproof: {signed} signatures and {shared} shared secrets, {refused} of them acceptable but refused");
    println!("{left_out} more shared secrets have another ASN.1 form, and are left out");
}

/// Known signatures: those of the test `ethereum_end_to_end_example` in the crate, and one that Bitcoin's developers
/// use for RFC 6979 on this curve: the secret key 1 and the hash of "Satoshi Nakamoto"
fn known(cases: &mut Cases) {
    let hash = Sha256::digest(b"Satoshi Nakamoto").into();
    let (signature, _) = cases.sign(&Scalar::ONE, &hash);
    assert_eq!(
        hex(&signature.to_bytes()),
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8\
         2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"
    );
    let key = NonZeroScalar::from_repr(FieldBytes::from([1; 32])).unwrap();
    cases.sign(&key, &hash);
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    let (mut cases, mut numbers) = (Cases::default(), Numbers(20261221));
    known(&mut cases);
    keys(&mut cases, &mut numbers);
    signatures(&mut cases, &mut numbers);
    special(&mut cases, &mut numbers);
    exchanges(&mut cases, &mut numbers);
    of_wycheproof(&mut cases);
    if let Some(folder) = Path::new(&path).parent() {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(&path, &cases.text).unwrap();
    println!("wrote {} cases, and {} of their signatures are valid", cases.count, cases.valid);
}
