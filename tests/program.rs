//! Runs the program as a caller would.

use std::io::{ErrorKind, Write};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn start(arguments: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_bcrypt-pbkdf"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Sends the input, and closes it. The program may have refused it and gone before its end.
fn send(child: &mut Child, input: &[u8]) {
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
}

fn run(arguments: &[&str], input: &[u8]) -> Output {
    let mut child = start(arguments);
    send(&mut child, input);
    child.wait_with_output().unwrap()
}

fn request(rounds: u32, key: u32, passphrase: &[u8], salt: &[u8]) -> Vec<u8> {
    let numbers = [rounds, key, passphrase.len() as u32, salt.len() as u32];
    [&numbers.map(u32::to_be_bytes).concat(), passphrase, salt].concat()
}

/// The salt and the number of rounds in an OpenSSH private key file.
fn salt_and_rounds(file: &str) -> (Vec<u8>, u32) {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let base64 = file.split("-----").nth(2).unwrap();
    let bits: Vec<u8> = base64
        .bytes()
        .filter_map(|byte| DIGITS.iter().position(|&digit| digit == byte))
        .flat_map(|digit| (0..6).rev().map(move |bit| (digit >> bit & 1) as u8))
        .collect();
    let bytes: Vec<u8> = bits
        .chunks_exact(8)
        .map(|bits| bits.iter().fold(0, |byte, bit| byte << 1 | bit))
        .collect();

    let mut rest = bytes.strip_prefix(b"openssh-key-v1\0").unwrap();
    let mut next = || {
        let (length, after) = rest.split_first_chunk().unwrap();
        let (string, after) = after.split_at(u32::from_be_bytes(*length) as usize);
        rest = after;
        string
    };
    let (_cipher, kdf, options) = (next(), next(), next());
    assert_eq!(kdf, b"bcrypt");
    let (salt, rounds) = options[4..].split_last_chunk().unwrap();
    (salt.to_vec(), u32::from_be_bytes(*rounds))
}

/// The keys next to these files opened them when against-ssh-keygen.py made both.
#[test]
fn keys_of_files_made_by_ssh_keygen() {
    for name in [
        "ecdsa-3des-cbc-2",
        "ecdsa-aes256-gcm-100",
        "ed25519-aes256-ctr-16",
        "ed25519-chacha20-poly1305-1",
    ] {
        let path = format!("{}/tests/keys/{name}", env!("CARGO_MANIFEST_DIR"));
        let (salt, rounds) = salt_and_rounds(&std::fs::read_to_string(&path).unwrap());
        let passphrase = std::fs::read(format!("{path}.pass")).unwrap();
        let key = std::fs::read_to_string(format!("{path}.key")).unwrap();
        let key = key.trim_end();

        let output = run(
            &[],
            &request(rounds, key.len() as u32 / 2, &passphrase, &salt),
        );
        let made: String = output
            .stdout
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(made, key, "{name}");
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn bad_requests_have_a_status_each_and_give_no_key() {
    let good = request(1, 32, b"SECRET", b"salt");
    let little_endian = [
        [1u32, 32, 6, 4].map(u32::to_le_bytes).concat(),
        b"SECRETsalt".to_vec(),
    ];
    let longest = vec![b'x'; 1 << 20];
    let too_long = vec![b'x'; (1 << 20) + 1];
    for (status, input) in [
        (0, good.clone()),
        (0, request(1, 1024, &longest, &longest)),
        (3, vec![]),
        (3, good[..15].to_vec()),
        (3, good[..good.len() - 1].to_vec()),
        (3, [&good[..], b"\n"].concat()),
        (4, request(0, 32, b"SECRET", b"salt")),
        (5, request(1, 0, b"SECRET", b"salt")),
        (5, request(1, 1025, b"SECRET", b"salt")),
        (5, request(1, 32, b"", b"salt")),
        (5, request(1, 32, &too_long, b"salt")),
        (5, request(1, 32, b"SECRET", b"")),
        (5, request(1, 32, b"SECRET", &too_long)),
        (5, little_endian.concat()),
    ] {
        let output = run(&[], &input);
        let message = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(status), "{message}");
        assert_eq!(output.stdout.is_empty(), status != 0, "{message}");
        assert_eq!(message.is_empty(), status == 0);
        assert!(!message.contains("SECRET"), "{message}");
    }
}

#[test]
fn arguments() {
    let help = run(&["--help"], b"");
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stdout.starts_with(b"Usage: bcrypt-pbkdf"));
    let version = run(&["--version"], b"");
    assert_eq!(
        version.stdout,
        concat!("bcrypt-pbkdf ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );

    // A passphrase that somebody gives as an argument is not repeated.
    let wrong = run(&["SECRET"], b"");
    assert_eq!(wrong.status.code(), Some(2));
    assert!(!String::from_utf8(wrong.stderr).unwrap().contains("SECRET"));
}

#[test]
fn ends_when_its_reader_goes_away() {
    let mut child = start(&[]);
    // More rounds than anybody could wait for.
    send(&mut child, &request(u32::MAX, 48, b"passphrase", b"salt"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "it ended while there was a reader"
    );
    drop(child.stdout.take());
    let gone = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if gone.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            panic!("still running without a reader");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(1));
}
