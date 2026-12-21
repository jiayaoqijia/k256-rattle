// Copyright 2026 The k256-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// What bench/src/times.rs measures, with the Rust crate `k256`

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::{PublicKey, SecretKey};
use std::hint::black_box;
use std::time::Instant;

const COUNT: usize = 32;
const RUNS: usize = 101;

struct Random {
    state: u64,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.state ^ self.state >> 32
    }

    fn bytes(&mut self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for byte in bytes.iter_mut() {
            *byte = self.next() as u8;
        }
        bytes
    }
}

// The least time of all runs, for one call.
fn report<F: FnMut()>(name: &str, mut all: F) {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        all();
        best = best.min(start.elapsed().as_nanos() as u64);
    }
    let nanos = best / COUNT as u64;
    println!("{:<34} {:>4}.{:02} us", name, nanos / 1000, nanos % 1000 / 10);
}

fn main() {
    let mut random = Random { state: 20261221 };
    let mut keys: Vec<SecretKey> = Vec::new();
    let mut signers: Vec<SigningKey> = Vec::new();
    let mut publics: Vec<PublicKey> = Vec::new();
    let mut encoded: Vec<Box<[u8]>> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut signatures: Vec<(Signature, RecoveryId)> = Vec::new();
    for _ in 0..COUNT {
        let key = SecretKey::from_slice(&random.bytes()).unwrap();
        let hash = random.bytes();
        let signer = SigningKey::from(&key);
        signatures.push(signer.sign_prehash_recoverable(&hash));
        encoded.push(key.public_key().to_sec1_bytes());
        publics.push(key.public_key());
        hashes.push(hash);
        keys.push(key);
        signers.push(signer);
    }
    let verifiers: Vec<VerifyingKey> = publics.iter().map(VerifyingKey::from).collect();

    report("public key from a secret key", || {
        for key in black_box(&keys).iter() {
            black_box(key.public_key());
        }
    });
    report("public key from 33 bytes", || {
        for bytes in black_box(&encoded).iter() {
            let _ = black_box(PublicKey::from_sec1_bytes(bytes));
        }
    });
    report("sign_prehash_recoverable", || {
        for i in 0..COUNT {
            black_box(black_box(&signers)[i].sign_prehash_recoverable(&hashes[i]));
        }
    });
    report("verify_prehash", || {
        for i in 0..COUNT {
            let _ = black_box(black_box(&verifiers)[i].verify_prehash(&hashes[i], &signatures[i].0));
        }
    });
    report("recover_from_prehash", || {
        for i in 0..COUNT {
            let (signature, id) = &signatures[i];
            let _ = black_box(VerifyingKey::recover_from_prehash(&black_box(&hashes)[i], signature, *id));
        }
    });
    report("diffie_hellman", || {
        for i in 0..COUNT {
            black_box(black_box(&keys)[i].diffie_hellman(&publics[COUNT - 1 - i]));
        }
    });
}
