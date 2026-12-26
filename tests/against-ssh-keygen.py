#!/usr/bin/env python3
"""Checks bcrypt-pbkdf against ssh-keygen and openssl.

  against-ssh-keygen.py PROGRAM         make key files in many ways, and open each one
  against-ssh-keygen.py PROGRAM --keep FOLDER   make the few files that the tests keep

To open a file is to turn its passphrase into the key with PROGRAM, decrypt the file with the
openssl command, and look for what ssh-keygen put there: the same random number twice, the type of
the key, and the padding 1, 2, 3, and so on.

It opens only files that it has just made, with the passphrases below. It gives ssh-keygen each
passphrase, and openssl each key, as an argument, which other users of the system may see. So never
change it to open a key file that somebody uses.
"""
import base64
import itertools
import os
import struct
import subprocess
import sys
import tempfile

# For each cipher: the lengths of its key and its IV, openssl's name for it, and what follows the
# IV there. GCM is counter mode from block 2, and this ChaCha20 starts at block 1.
CIPHERS = {
    "3des-cbc": (24, 8, "des-ede3-cbc", b""),
    "aes128-cbc": (16, 16, "aes-128-cbc", b""),
    "aes192-cbc": (24, 16, "aes-192-cbc", b""),
    "aes256-cbc": (32, 16, "aes-256-cbc", b""),
    "aes128-ctr": (16, 16, "aes-128-ctr", b""),
    "aes192-ctr": (24, 16, "aes-192-ctr", b""),
    "aes256-ctr": (32, 16, "aes-256-ctr", b""),
    "aes128-gcm@openssh.com": (16, 12, "aes-128-ctr", b"\0\0\0\2"),
    "aes256-gcm@openssh.com": (32, 12, "aes-256-ctr", b"\0\0\0\2"),
    "chacha20-poly1305@openssh.com": (64, 0, "chacha20", b"\1" + bytes(15)),
}
TYPES = [("ed25519", None), ("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521"), ("rsa", "2048")]
PASSPHRASES = [
    "correct horse battery staple",
    "пароль 密码 42!",
    "a passphrase that is longer than the 72 bytes where the older bcrypt stops reading, by far",
    " 1234 ",
]
ROUNDS = [1, 2, 16, 100]


def strings(data):
    """The strings at the start of the data, each after its length, as far as they are asked for."""
    at = 0
    while True:
        length, = struct.unpack_from(">I", data, at)
        yield data[at + 4:at + 4 + length]
        at += 4 + length


def derive(program, passphrase, salt, rounds, length):
    request = struct.pack(">4I", rounds, length, len(passphrase), len(salt)) + passphrase + salt
    return subprocess.run([program], input=request, stdout=subprocess.PIPE, check=True).stdout


def open_file(program, path, passphrase):
    """Returns the derived bytes, and whether they opened the file."""
    with open(path) as file:
        data = base64.b64decode("".join(file.read().split("-----")[2].split()))
    magic = b"openssh-key-v1\0"
    assert data.startswith(magic)
    fields = strings(data[len(magic):])
    cipher, kdf, options = next(fields).decode(), next(fields), next(fields)
    assert kdf == b"bcrypt"
    salt = next(strings(options))
    rounds, = struct.unpack(">I", options[4 + len(salt):])
    after = len(magic) + 4 + len(cipher) + 4 + len(kdf) + 4 + len(options) + 4
    fields = strings(data[after:])
    public, secret = next(fields), next(fields)

    key_length, iv_length, name, counter = CIPHERS[cipher]
    derived = derive(program, passphrase, salt, rounds, key_length + iv_length)
    assert len(derived) == key_length + iv_length
    key, iv = derived[:key_length], derived[key_length:] + counter
    if name == "chacha20":
        key = key[:32]
    plain = subprocess.run(
        ["openssl", "enc", "-d", "-" + name, "-nopad", "-K", key.hex(), "-iv", iv.hex()],
        input=secret, stdout=subprocess.PIPE, check=True).stdout
    key_type = next(strings(public))
    padding = plain[-1]  # or a letter of the comment, when the block was full without padding
    opened = (
        plain[:4] == plain[4:8]
        and plain[8:].startswith(struct.pack(">I", len(key_type)) + key_type)
        and (padding > 24 or plain.endswith(bytes(range(1, padding + 1))))
    )
    return derived, opened


def make(path, kind, bits, cipher, rounds, passphrase):
    command = ["ssh-keygen", "-q", "-t", kind, "-Z", cipher, "-a", str(rounds), "-N", passphrase,
               "-C", "made for a test", "-f", path]
    subprocess.run(command + (["-b", bits] if bits else []), check=True)


def main():
    if len(sys.argv) != 2 and (len(sys.argv) != 4 or sys.argv[2] != "--keep"):
        sys.exit("usage: against-ssh-keygen.py PROGRAM [--keep FOLDER]")
    program = os.path.abspath(sys.argv[1])
    if len(sys.argv) == 4:
        kept = [("ed25519", None, "aes256-ctr", 16, 0), ("ecdsa", "256", "3des-cbc", 2, 1),
                ("ed25519", None, "chacha20-poly1305@openssh.com", 1, 2),
                ("ecdsa", "521", "aes256-gcm@openssh.com", 100, 3)]
        for kind, bits, cipher, rounds, which in kept:
            path = os.path.join(sys.argv[3], f"{kind}-{cipher.split('@')[0]}-{rounds}")
            passphrase = PASSPHRASES[which]
            make(path, kind, bits, cipher, rounds, passphrase)
            os.remove(path + ".pub")
            derived, opened = open_file(program, path, passphrase.encode())
            assert opened, path
            with open(path + ".pass", "wb") as file:
                file.write(passphrase.encode())
            with open(path + ".key", "w") as file:
                file.write(derived.hex() + "\n")
        return

    count = 0
    types = itertools.cycle(TYPES)
    with tempfile.TemporaryDirectory() as folder:
        for passphrase, cipher, rounds in itertools.product(PASSPHRASES, CIPHERS, ROUNDS):
            kind, bits = next(types)
            path = os.path.join(folder, str(count))
            make(path, kind, bits, cipher, rounds, passphrase)
            what = f"{kind} {bits or ''} {cipher}, {rounds} rounds, {passphrase!r}"
            assert open_file(program, path, passphrase.encode())[1], what
            if rounds == 1 and "cbc" not in cipher:
                assert not open_file(program, path, passphrase.encode() + b"?")[1], what
            count += 1
    print(f"{count} files made by ssh-keygen, all opened")


main()
