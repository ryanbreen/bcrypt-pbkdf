//! What the standard library has no safe call for. All of the program's unsafe code is here.
#![allow(unsafe_code)]

use std::ffi::{c_int, c_short};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, BorrowedFd};

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

// These values are the same on Linux, macOS, and FreeBSD.
const RLIMIT_CORE: c_int = 4;
const POLLOUT: c_short = 0x04;
const POLLERR: c_short = 0x08;
const POLLHUP: c_short = 0x10;

// The count's type differs between systems.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
type Count = std::ffi::c_uint;
#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
type Count = std::ffi::c_ulong;

extern "C" {
    fn poll(fds: *mut PollFd, count: Count, timeout: c_int) -> c_int;
    fn setrlimit(resource: c_int, limits: *const [u64; 2]) -> c_int;
    #[cfg(target_os = "linux")]
    fn prctl(option: c_int, ...) -> c_int;
}

/// Makes sure that this process never leaves a core dump.
pub fn forbid_core_dumps() -> Result<()> {
    // SAFETY: a struct rlimit is two integers of at most 64 bits each, so it fits in this array,
    // and zeros are zeros at any width. The call only reads it.
    if unsafe { setrlimit(RLIMIT_CORE, &[0, 0]) } != 0 {
        return Err(Error::last_os_error());
    }
    // Linux can hand a dump to a program, whatever the limit says, unless the process forbids it.
    #[cfg(target_os = "linux")]
    {
        const PR_SET_DUMPABLE: c_int = 4;
        // SAFETY: this option takes one integer and touches no memory of ours.
        if unsafe { prctl(PR_SET_DUMPABLE, 0 as std::ffi::c_ulong) } != 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether nobody is left to read what is written to this pipe or socket. Does not wait.
pub fn reader_is_gone(output: BorrowedFd) -> bool {
    let mut poll_fd = PollFd {
        fd: output.as_raw_fd(),
        events: POLLOUT,
        revents: 0,
    };
    // SAFETY: the pointer is to one valid entry, as the count says, for the length of the call.
    let found = unsafe { poll(&mut poll_fd, 1, 0) };
    found > 0 && poll_fd.revents & (POLLERR | POLLHUP) != 0
}

/// Writes a value in a way that the compiler may not leave out, though nobody reads it again.
pub fn overwrite<T: Copy>(place: &mut T, value: T) {
    // SAFETY: a mutable reference is always valid to write to.
    unsafe { std::ptr::write_volatile(place, value) }
}
