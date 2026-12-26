# bcrypt-pbkdf

This program does one step of opening an OpenSSH private key that has a passphrase. A passphrase, a salt, and a number
of rounds go in, and the key that decrypts the file comes out. It doesn't read key files, and it doesn't decrypt
anything. That's all of it.

## It is a port

The function is called `bcrypt_pbkdf`. Ted Unangst (tedu@openbsd.org) wrote it for OpenBSD in 2013, and OpenSSH carries
it. This is his `bcrypt_pbkdf.c`, from OpenSSH 10.0p1, moved to Rust, under his license, which is in [LICENSE](LICENSE).
Thank you, Ted.

Blowfish and SHA-512, which the function needs, are not ports. Blowfish follows Bruce Schneier's description of it, and
the paper by Niels Provos and David Mazières that turned it into bcrypt. SHA-512 follows FIPS 180-4. Thanks to all of
them too.

## Why it is a program of its own

I have a project called Wonderland, which is command-line programs written without reading anybody else's source. Its
`ssh` has to open private keys, and as far as I could find, this one function is described nowhere except in source. So
I could have a rule, or I could have a passphrase on my key. Now the function lives here, openly a port, and Wonderland
runs it as a separate program that it knows only from the outside.

Claude wrote the code and the checks, as it does for Wonderland.

## Building it

    cargo build --release

It uses no outside crates. The program is then `target/release/bcrypt-pbkdf`, and `man ./bcrypt-pbkdf.1` shows its
manual page.

## Calling it

Write one request to its standard input, close that, and read the key from its standard output:

| Bytes | What |
| --- | --- |
| 4 | the number of rounds, at least 1 |
| 4 | K, the length of the key, from 1 to 1024 |
| 4 | P, the length of the passphrase, from 1 to 1048576 |
| 4 | S, the length of the salt, from 1 to 1048576 |
| P | the passphrase |
| S | the salt |

Each number has its highest byte first. The answer is K bytes, with nothing before or after them. In Python:

```python
import struct, subprocess

def derive(passphrase, salt, rounds, length):
    request = struct.pack(">4I", rounds, length, len(passphrase), len(salt)) + passphrase + salt
    return subprocess.run(["bcrypt-pbkdf"], input=request, stdout=subprocess.PIPE, check=True).stdout
```

For a key file, ask for the length of the cipher's key and of its IV together: 48 bytes for `aes256-ctr`, the usual one.
The key comes first, and the IV after it. The length matters, because a shorter key is usually
not the start of a longer one.

Use the key only if the exit status is 0. If writing fails partway, some of its bytes may already be out. With every
other status, one line on standard error says what is wrong:

| Status | Meaning |
| --- | --- |
| 0 | the whole key was written |
| 1 | reading or writing failed, or nobody was left to read the key |
| 2 | wrong arguments, or standard input or output is a terminal |
| 3 | the request is shorter or longer than its numbers say |
| 4 | the number of rounds is zero |
| 5 | a length is out of range |

Numbers with their lowest byte first are always refused, because the length of the key is then out of range.

There is no limit on the rounds, so a caller that reads files from strangers should set one. If the caller goes away,
the program notices before the next hash, and ends.

## What it does with secrets

The passphrase, the salt, and the key go through the pipes and nowhere else: not into arguments, the environment, files,
or messages. The program turns off its own core dumps, and it wipes its buffers after use, the passphrase as soon as it
has been hashed. It can't wipe what the compiler leaves in registers and on the stack, and it doesn't lock its memory,
so a system that is short of memory could still write some of it to swap.

Use pipes on your side too. The request holds the passphrase, and if a shell sends the key to a file with `>`, other
users can usually read that file.

Three calls to the system have no safe version in Rust's standard library, and neither does a write that the compiler
may not skip. That unsafe code is in `src/sys.rs`, and the compiler refuses it anywhere else.

## How it was checked

On December 26, 2026, on an ARM Mac, and in Debian 13 on the same machine:

- `ssh-keygen` from OpenSSH 10.0p1 made 160 key files: 4 passphrases, all 10 of its ciphers, and 1, 2, 16, and 100
  rounds, with Ed25519, ECDSA, and RSA keys. One passphrase has no ASCII letters, and one is longer than 72 bytes. This
  program made the key for each file, `openssl` decrypted it, and all 160 opened. A wrong passphrase opened none of the
  24 that I tried it on.
- Debian's `python3-bcrypt` 4.2.0 gave the same bytes in 576 cases: every length of key from 1 to 512, and 64 pairs of
  odd lengths of passphrase and salt. It stops at 512. For 513 to 1024, only the half or more that can be worked out
  from its longest key was compared.
- While the program worked, the passphrase was not in its memory.
- The program was run on macOS and Linux, both on ARM. For FreeBSD the code has only been through the compiler's checks,
  not linked or run.

With 100 rounds it took 652 ms, and `ssh-keygen -y` took 641 ms to open a key file and print its public half. Those are
the medians of 21 runs of each, in turns, in Debian.

`cargo test` runs without `ssh-keygen`. It uses four of the key files, which are in `tests/keys` with their passphrases.
They were made for this, and they open nothing. It also computes the digits of pi that Blowfish starts from. To do the
big check again, with `ssh-keygen`, `openssl`, and Python 3 at hand:

    python3 tests/against-ssh-keygen.py target/release/bcrypt-pbkdf
