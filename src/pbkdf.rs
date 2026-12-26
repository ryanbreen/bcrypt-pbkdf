/*
 * A port to Rust of bcrypt_pbkdf.c, revision 1.16 of OpenBSD, as OpenSSH 10.0p1 carries it.
 *
 * Copyright (c) 2013 Ted Unangst <tedu@openbsd.org>
 * Copyright (c) 2026 Ryan Breen <ryan@ryanbreen.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

//! PBKDF2 of PKCS #5, with a hash made from bcrypt in the place of its own. Two things differ
//! from bcrypt: the passphrase and the salt go through SHA-512 first, and the text that is
//! encrypted is longer, which makes a hash of 32 bytes.
//!
//! One thing differs from PBKDF2: the bytes of each hash are spread over the whole key, so that
//! nobody can compute a part of the key for less than the price of all of it.

use crate::blowfish::{Blowfish, NO_SALT};
use crate::secret::Secret;
use crate::sha512::sha512;

const HASH: usize = 32;
const TEXT: &[u8; HASH] = b"OxychromaticBlowfishSwatDynamite";

/// The longest key: with more, a hash would have too few bytes to go around.
pub const LONGEST_KEY: usize = HASH * HASH;

/// Fills the key, whose length is from 1 to `LONGEST_KEY`. Asks `go_on` before each hash, and
/// returns false, with the key unfinished, as soon as the answer is no. The rounds are at least 1.
/// The passphrase is wiped as soon as it has been used.
pub fn bcrypt_pbkdf(
    passphrase: Secret<Vec<u8>>,
    salt: &[u8],
    rounds: u32,
    key: &mut [u8],
    mut go_on: impl FnMut() -> bool,
) -> bool {
    let mut digest = Secret([0u8; 64]);
    sha512(&passphrase, &mut digest);
    drop(passphrase);
    let mut pass_words = Secret([0u32; 16]);
    to_words(&*digest, &mut *pass_words);

    let mut salt_words = Secret([0u32; 16]);
    let mut counted_salt = Secret(vec![0u8; salt.len() + 4]);
    counted_salt[..salt.len()].copy_from_slice(salt);
    let mut hash = Secret([0u8; HASH]);
    let mut sum = Secret([0u8; HASH]);

    let hashes = key.len().div_ceil(HASH);
    for first in 0..hashes {
        // The first round takes the salt and the number of this hash, counted from 1.
        counted_salt[salt.len()..].copy_from_slice(&(first as u32 + 1).to_be_bytes());
        sha512(&counted_salt, &mut digest);
        sum.fill(0);
        for round in 0..rounds {
            // Each later round takes the hash of the one before it.
            if round > 0 {
                sha512(&*hash, &mut digest);
            }
            if !go_on() {
                return false;
            }
            to_words(&*digest, &mut *salt_words);
            bcrypt_hash(&pass_words, &salt_words, &mut hash);
            for (sum, byte) in sum.iter_mut().zip(hash.iter()) {
                *sum ^= byte;
            }
        }
        for (place, byte) in key.iter_mut().skip(first).step_by(hashes).zip(sum.iter()) {
            *place = *byte;
        }
    }
    true
}

fn bcrypt_hash(pass: &[u32; 16], salt: &[u32; 16], hash: &mut [u8; HASH]) {
    let mut state = Blowfish::new();
    state.expand_key(salt, pass);
    for _ in 0..64 {
        state.expand_key(&NO_SALT, salt);
        state.expand_key(&NO_SALT, pass);
    }

    let mut block = Secret([0u32; 2]);
    for (hash, text) in hash.chunks_exact_mut(8).zip(TEXT.chunks_exact(8)) {
        to_words(text, &mut *block);
        for _ in 0..64 {
            state.encrypt(&mut block);
        }
        // The text is read with the high byte of each word first, and the hash is written with
        // the low byte first.
        for (bytes, word) in hash.chunks_exact_mut(4).zip(block.iter()) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
    }
}

fn to_words(bytes: &[u8], words: &mut [u32]) {
    for (word, bytes) in words.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = bytes
            .iter()
            .fold(0, |word, &byte| word << 8 | u32::from(byte));
    }
}
