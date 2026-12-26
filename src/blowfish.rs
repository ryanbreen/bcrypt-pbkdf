//! Blowfish, with the key setup that takes a salt. Written from the published descriptions: the
//! cipher from Bruce Schneier's "Description of a New Variable-Length Key, 64-Bit Block Cipher
//! (Blowfish)" (1994), and the setup from "A Future-Adaptable Password Scheme", by Niels Provos
//! and David Mazières (1999), where it is called ExpandKey.

use crate::pi;
use crate::secret::Secret;

/// The salt that changes nothing.
pub const NO_SALT: [u32; 16] = [0; 16];

pub struct Blowfish {
    p: Secret<[u32; 18]>,
    s: Secret<[[u32; 256]; 4]>,
}

impl Blowfish {
    pub fn new() -> Blowfish {
        Blowfish {
            p: Secret(pi::P),
            s: Secret(pi::S),
        }
    }

    /// Mixes a key and a salt into the subkeys and the S-boxes. Both start again at their first
    /// word when they run out.
    pub fn expand_key(&mut self, salt: &[u32; 16], key: &[u32]) {
        for (subkey, word) in self.p.iter_mut().zip(key.iter().cycle()) {
            *subkey ^= word;
        }
        let mut block = Secret([0u32; 2]);
        let mut at = 0;
        for i in (0..18).step_by(2) {
            self.next(&mut block, salt, &mut at);
            self.p[i..i + 2].copy_from_slice(&*block);
        }
        for s in 0..4 {
            for i in (0..256).step_by(2) {
                self.next(&mut block, salt, &mut at);
                self.s[s][i..i + 2].copy_from_slice(&*block);
            }
        }
    }

    #[inline(always)]
    fn next(&self, block: &mut [u32; 2], salt: &[u32; 16], at: &mut usize) {
        block[0] ^= salt[*at % 16];
        block[1] ^= salt[(*at + 1) % 16];
        *at += 2;
        self.encrypt(block);
    }

    #[inline(always)]
    pub fn encrypt(&self, block: &mut [u32; 2]) {
        let (p, s) = (&*self.p, &*self.s);
        let f = |x: u32| {
            let [a, b, c, d] = x.to_be_bytes().map(usize::from);
            (s[0][a].wrapping_add(s[1][b]) ^ s[2][c]).wrapping_add(s[3][d])
        };
        let [mut left, mut right] = *block;
        for i in (0..16).step_by(2) {
            left ^= p[i];
            right ^= f(left);
            right ^= p[i + 1];
            left ^= f(right);
        }
        *block = [right ^ p[17], left ^ p[16]];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the test vectors that Schneier publishes for the cipher.
    #[test]
    fn published_vectors() {
        for (key, plain, cipher) in [
            ([0, 0], [0, 0], [0x4ef99745, 0x6198dd78]),
            ([!0, !0], [!0, !0], [0x51866fd5, 0xb85ecb8a]),
            (
                [0x01234567, 0x89abcdef],
                [0x11111111, 0x11111111],
                [0x61f9c380, 0x2281b096],
            ),
        ] {
            let mut blowfish = Blowfish::new();
            blowfish.expand_key(&NO_SALT, &key);
            let mut block = plain;
            blowfish.encrypt(&mut block);
            assert_eq!(block, cipher);
        }
    }
}
