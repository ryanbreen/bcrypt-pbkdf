//! Buffers that are wiped when they go out of use. They are filled in place, never returned by
//! value once they hold a secret, so that no copy stays behind.

use crate::sys::overwrite;
use std::ops::{Deref, DerefMut};

pub struct Secret<T: Wipe>(pub T);

pub trait Wipe {
    fn wipe(&mut self);
}

macro_rules! wipe_integers {
    ($($integer:ty)*) => {
        $(impl Wipe for $integer {
            fn wipe(&mut self) {
                overwrite(self, 0);
            }
        })*
    };
}
wipe_integers!(u8 u32 u64);

impl<T: Wipe, const N: usize> Wipe for [T; N] {
    fn wipe(&mut self) {
        self.iter_mut().for_each(T::wipe);
    }
}

/// A vector must have its final size from the start: one that grows leaves its old bytes behind.
impl Wipe for Vec<u8> {
    fn wipe(&mut self) {
        self.iter_mut().for_each(u8::wipe);
    }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiping_leaves_only_zeros() {
        let mut bytes = vec![7u8; 100];
        bytes.wipe();
        assert_eq!(bytes, [0; 100]);
        let mut boxes = [[7u32; 256]; 4];
        boxes.wipe();
        assert_eq!(boxes, [[0; 256]; 4]);
    }
}
