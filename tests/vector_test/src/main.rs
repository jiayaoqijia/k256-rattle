// Copyright 2026 The k256-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Reads the file named on the command line, which tests/oracle wrote, and does each case again with this library.
// The first lines of tests/oracle/src/main.rs say what a line holds.

use k256::{PublicKey, RecoveryId, SecretKey, Signature};

fn value(digit: u8) -> u8 {
    if digit <= b'9' { digit - b'0' } else { digit - b'a' + 10 }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut bytes = Vec::new();
    if text == "-" {
        return bytes;
    }
    let mut i = 0;
    while i < digits.len() {
        bytes.push(value(digits[i]) << 4 | value(digits[i + 1]));
        i += 2;
    }
    bytes
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    if bytes.is_empty() {
        text.push('-');
    }
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[(*byte >> 4) as usize]));
        text.push(char::from(b"0123456789abcdef"[(*byte & 15) as usize]));
    }
    text
}

fn array(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut array = [0; 32];
    array.copy_from_slice(&bytes);
    array
}

fn both_forms(key: Option<PublicKey>) -> String {
    match key {
        Some(key) => format!("={}{}", hex(&key.to_sec1_bytes()), hex(&key.to_uncompressed_bytes())),
        None => "!".to_string(),
    }
}

// The key has to come back from its own bytes, and to accept what was signed.
fn signed(secret: &str, hash: &str) -> String {
    let (key, hash) = (SecretKey::from_bytes(&array(secret)).unwrap(), array(hash));
    let (signature, id) = match key.sign_prehash_recoverable(&hash) {
        Some(signed) => signed,
        None => return "!".to_string(),
    };
    let public = key.verifying_key().unwrap();
    let plain = key.sign_prehash(&hash).unwrap();
    let mut halves = signature.r_bytes().to_vec();
    halves.extend_from_slice(&signature.s_bytes());
    let fine = key.to_bytes() == array(secret)
        && plain.to_bytes() == signature.to_bytes()
        && halves == signature.to_bytes().to_vec()
        && !signature.is_high()
        && RecoveryId::new(id.is_y_odd(), id.is_x_reduced()).to_byte() == id.to_byte()
        && public.verify_prehash(&hash, &signature);
    if !fine {
        return "its own signature".to_string();
    }
    format!("{} {}", hex(&signature.to_bytes()), id.to_byte())
}

fn verified(public: &str, hash: &str, signature: &str) -> String {
    match (PublicKey::from_sec1_bytes(&unhex(public)), Signature::from_slice(&unhex(signature))) {
        (Some(key), Some(signature)) => {
            if key.verify_prehash(&array(hash), &signature) { "=01".to_string() } else { "=00".to_string() }
        }
        _ => "!".to_string(),
    }
}

fn recovered(hash: &str, signature: &str, id: &str) -> String {
    let id = RecoveryId::from_byte(id.as_bytes()[0] - b'0').unwrap();
    let key = match Signature::from_slice(&unhex(signature)) {
        Some(signature) => PublicKey::recover_from_prehash(&array(hash), &signature, id),
        None => None,
    };
    match key {
        Some(key) => format!("={}", hex(&key.to_sec1_bytes())),
        None => "!".to_string(),
    }
}

fn normalized(signature: &str) -> String {
    match Signature::from_slice(&unhex(signature)) {
        Some(signature) => {
            let low = signature.normalize_s();
            if signature.is_high() == (low.to_bytes() == signature.to_bytes()) {
                return "high and low".to_string();
            }
            format!("={}", hex(&low.to_bytes()))
        }
        None => "!".to_string(),
    }
}

fn exchanged(secret: &str, public: &str) -> String {
    match (SecretKey::from_bytes(&array(secret)), PublicKey::from_sec1_bytes(&unhex(public))) {
        (Some(key), Some(other)) => {
            let point = key.shared_point(&other).unwrap();
            format!("={}{}", hex(key.diffie_hellman(&other).raw_secret_bytes()), hex(&point.to_sec1_bytes()))
        }
        _ => "!".to_string(),
    }
}

fn answer(words: &[&str]) -> String {
    match words[0] {
        "K" => both_forms(SecretKey::from_bytes(&array(words[1])).and_then(|key| key.public_key())),
        "D" => both_forms(PublicKey::from_sec1_bytes(&unhex(words[1]))),
        "S" => signed(words[1], words[2]),
        "V" => verified(words[1], words[2], words[3]),
        "R" => recovered(words[1], words[2], words[3]),
        "N" => normalized(words[1]),
        "E" => exchanged(words[1], words[2]),
        _ => "what is this?".to_string(),
    }
}

// How many words of a line are the question.
fn asked(kind: &str) -> usize {
    match kind {
        "V" | "R" => 4,
        "S" | "E" => 3,
        _ => 2,
    }
}

fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read_to_string(&path) {
        Ok(data) => data,
        Err(error) => {
            println!("can't read {}: {}", path, error);
            std::process::exit(2);
        }
    };
    let (mut passed, mut failed) = (0, 0);
    let (mut valid, mut invalid) = (0, 0);
    for line in data.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        let count = asked(words[0]);
        let expected = words[count..].join(" ");
        let found = answer(&words[..count]);
        if found == expected {
            passed += 1;
        } else {
            failed += 1;
            if failed <= 20 {
                println!("{}\n  here:  {}\n  there: {}", words[..count].join(" "), found, expected);
            }
        }
        if words[0] == "V" {
            valid += (expected == "=01") as usize;
            invalid += (expected != "=01") as usize;
        }
    }
    println!("{} signatures that are valid and {} that aren't", valid, invalid);
    println!("{} passed, {} failed", passed, failed);
    if failed > 0 || passed == 0 {
        std::process::exit(1);
    }
}
