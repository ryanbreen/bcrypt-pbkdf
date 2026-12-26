//! One step for programs that open OpenSSH private keys: a passphrase in, a key out.
#![deny(unsafe_code)]

mod blowfish;
mod pbkdf;
mod pi;
mod secret;
mod sha512;
mod sys;

use pbkdf::{bcrypt_pbkdf, LONGEST_KEY};
use secret::Secret;
use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::process::ExitCode;

const LONGEST_INPUT: usize = 1 << 20;

const HELP: &str = "\
Usage: bcrypt-pbkdf [--help | --version]
Turn a passphrase into the key that opens an OpenSSH private key file.

The request on standard input is four numbers and two strings, with nothing
before, between, or after them:

  4 bytes   the number of rounds, at least 1
  4 bytes   K, the length of the key, from 1 to 1024
  4 bytes   P, the length of the passphrase, from 1 to 1048576
  4 bytes   S, the length of the salt, from 1 to 1048576
  P bytes   the passphrase
  S bytes   the salt

Each number has its highest byte first. The request ends where standard input
ends, so close it. The K bytes of the key go to standard output, and nothing
else does. Neither may be a terminal.

Use pipes for both, not files. The request holds the passphrase, and other
users can often read a file that a shell makes for the key.

  --help      show this text
  --version   show the version

Exit status:
  0  the whole key was written
  1  reading or writing failed, or nobody was left to read the key
  2  wrong arguments, or a terminal
  3  the request is shorter or longer than its numbers say
  4  the number of rounds is zero
  5  a length is out of range
";

enum Failure {
    System(&'static str, io::Error),
    NobodyReads,
    Usage(&'static str),
    Request(&'static str),
    NoRounds,
    Length(&'static str),
}

impl Failure {
    fn status(&self) -> u8 {
        match self {
            Failure::System(..) | Failure::NobodyReads => 1,
            Failure::Usage(_) => 2,
            Failure::Request(_) => 3,
            Failure::NoRounds => 4,
            Failure::Length(_) => 5,
        }
    }
}

fn main() -> ExitCode {
    let failure = match run() {
        Ok(()) => return ExitCode::SUCCESS,
        Err(failure) => failure,
    };
    // No message repeats anything from the arguments or the request, in case it is a secret.
    let text = match &failure {
        Failure::System(what, error) => format!("{what}: {error}"),
        Failure::NobodyReads => "nobody is left to read the key".into(),
        Failure::NoRounds => "the number of rounds is zero".into(),
        Failure::Usage(text) | Failure::Request(text) | Failure::Length(text) => (*text).into(),
    };
    let _ = writeln!(io::stderr(), "bcrypt-pbkdf: {text}");
    ExitCode::from(failure.status())
}

fn run() -> Result<(), Failure> {
    let mut arguments = std::env::args_os().skip(1);
    if let Some(argument) = arguments.next() {
        let text = match argument.to_str() {
            Some("--help") => HELP,
            Some("--version") => concat!("bcrypt-pbkdf ", env!("CARGO_PKG_VERSION"), "\n"),
            _ => return Err(Failure::Usage("unknown argument (see --help)")),
        };
        if arguments.next().is_some() {
            return Err(Failure::Usage("too many arguments (see --help)"));
        }
        return io::stdout()
            .write_all(text.as_bytes())
            .map_err(write_failed);
    }

    sys::forbid_core_dumps().map_err(|error| Failure::System("cannot forbid core dumps", error))?;
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(Failure::Usage(
            "standard input and output must not be a terminal (see --help)",
        ));
    }

    // The standard library's own handles keep what goes through them in buffers of theirs.
    let mut input = unbuffered(io::stdin().as_fd()).map_err(read_failed)?;
    let mut output = unbuffered(io::stdout().as_fd()).map_err(write_failed)?;

    let mut rounds = [0; 4];
    let mut lengths = [[0; 4]; 3];
    fill(&mut input, &mut rounds)?;
    fill(&mut input, lengths.as_flattened_mut())?;
    let rounds = u32::from_be_bytes(rounds);
    let [key, passphrase, salt] = lengths.map(|bytes| u32::from_be_bytes(bytes) as usize);
    if rounds == 0 {
        return Err(Failure::NoRounds);
    }
    if !(1..=LONGEST_KEY).contains(&key) {
        return Err(Failure::Length(
            "the length of the key is not from 1 to 1024",
        ));
    }
    if !(1..=LONGEST_INPUT).contains(&passphrase) {
        return Err(Failure::Length(
            "the length of the passphrase is not from 1 to 1048576",
        ));
    }
    if !(1..=LONGEST_INPUT).contains(&salt) {
        return Err(Failure::Length(
            "the length of the salt is not from 1 to 1048576",
        ));
    }

    let mut passphrase = Secret(vec![0; passphrase]);
    let mut salt = Secret(vec![0; salt]);
    let mut key = Secret(vec![0; key]);
    fill(&mut input, &mut passphrase)?;
    fill(&mut input, &mut salt)?;
    let mut extra = Secret([0u8; 1]);
    match input.read_exact(&mut *extra) {
        Ok(()) => {
            return Err(Failure::Request(
                "the request is longer than its numbers say",
            ))
        }
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(read_failed(error)),
    }

    let go_on = || !sys::reader_is_gone(output.as_fd());
    if !bcrypt_pbkdf(passphrase, &salt, rounds, &mut key, go_on) {
        return Err(Failure::NobodyReads);
    }
    output.write_all(&key).map_err(write_failed)
}

fn unbuffered(stream: BorrowedFd) -> io::Result<File> {
    stream.try_clone_to_owned().map(File::from)
}

fn fill(input: &mut File, bytes: &mut [u8]) -> Result<(), Failure> {
    input.read_exact(bytes).map_err(|error| match error.kind() {
        ErrorKind::UnexpectedEof => Failure::Request("the request is shorter than its numbers say"),
        _ => read_failed(error),
    })
}

fn read_failed(error: io::Error) -> Failure {
    Failure::System("cannot read the request", error)
}

fn write_failed(error: io::Error) -> Failure {
    match error.kind() {
        ErrorKind::BrokenPipe => Failure::NobodyReads,
        _ => Failure::System("cannot write", error),
    }
}
