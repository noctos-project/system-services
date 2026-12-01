// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! The few illumos interfaces the service needs that the `libc` crate does
//! not provide. Layouts and constants are taken from illumos-gate:
//! `usr/src/uts/common/sys/timex.h` and `usr/src/head/auth_attr.h`.

use std::ffi::{c_char, c_int, CString};

/// `struct timex` from illumos's `<sys/timex.h>` (all fields 32-bit).
#[repr(C)]
#[derive(Default)]
struct Timex {
    modes: u32,
    offset: i32,
    freq: i32,
    maxerror: i32,
    esterror: i32,
    status: i32,
    constant: i32,
    precision: i32,
    tolerance: i32,
    ppsfreq: i32,
    jitter: i32,
    shift: i32,
    stabil: i32,
    jitcnt: i32,
    calcnt: i32,
    errcnt: i32,
    stbcnt: i32,
}

/// `STA_UNSYNC` from `<sys/timex.h>`: the clock is not synchronised.
const STA_UNSYNC: i32 = 0x0040;
/// `TIME_ERROR` from `<sys/timex.h>`: `ntp_adjtime` reports no synchronisation.
const TIME_ERROR: c_int = 5;

#[cfg_attr(target_os = "illumos", link(name = "secdb"))]
extern "C" {
    /// `<auth_attr.h>`: 1 if `user` holds authorisation `auth`, else 0.
    fn chkauthattr(auth: *const c_char, user: *const c_char) -> c_int;
}

extern "C" {
    /// `<sys/timex.h>`; with `modes == 0` it only reads the kernel's state.
    fn ntp_adjtime(tx: *mut Timex) -> c_int;
}

/// Whether `user` holds the RBAC authorisation `auth` (`chkauthattr(3SECDB)`).
pub fn has_authorization(auth: &str, user: &str) -> bool {
    let (Ok(auth), Ok(user)) = (CString::new(auth), CString::new(user)) else {
        return false;
    };
    // SAFETY: both pointers are valid NUL-terminated strings for the call.
    unsafe { chkauthattr(auth.as_ptr(), user.as_ptr()) == 1 }
}

/// Whether the kernel considers the clock synchronised (as Linux's
/// `adjtimex`-based check in systemd-timedated does).
pub fn clock_synchronized() -> bool {
    let mut tx = Timex::default();
    // SAFETY: `tx` is a valid, zeroed `struct timex`; modes 0 means read only.
    let state = unsafe { ntp_adjtime(&mut tx) };
    state >= 0 && state != TIME_ERROR && tx.status & STA_UNSYNC == 0
}

/// The login name of `uid`, from the password database.
pub fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as c_char; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the given lengths; `result` is set to
    // `&pwd` on success, and `pw_name` then points into `buf`.
    let rc = unsafe {
        libc::getpwuid_r(
            uid as libc::uid_t,
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: `pw_name` is a NUL-terminated string inside `buf`.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    name.to_str().ok().map(str::to_owned)
}

/// Set the system clock (`clock_settime(CLOCK_REALTIME)`); the illumos kernel
/// also writes the hardware clock.
pub fn set_realtime(usec: i64) -> std::io::Result<()> {
    let ts = libc::timespec {
        tv_sec: (usec / 1_000_000) as libc::time_t,
        tv_nsec: ((usec % 1_000_000) * 1_000) as libc::c_long,
    };
    // SAFETY: `ts` is a valid timespec.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Open the system log as `noctos-timedated[pid]`, facility `daemon`. The bus
/// starts the service with its standard streams on `/dev/null`, so syslog is
/// the only place its messages can go.
pub fn open_log() {
    // SAFETY: the identifier is a static NUL-terminated string, as
    // `openlog(3C)` requires (it keeps the pointer).
    unsafe {
        libc::openlog(
            c"noctos-timedated".as_ptr(),
            libc::LOG_PID,
            libc::LOG_DAEMON,
        )
    };
}

/// Write one message to the system log. `notice` is for changes, refusals and
/// failures (illumos's default `syslog.conf` records `daemon.notice` in
/// `/var/adm/messages`); otherwise the message is `daemon.info`.
pub fn log(notice: bool, message: &str) {
    let Ok(message) = CString::new(message.replace('\0', " ")) else {
        return;
    };
    let priority = if notice {
        libc::LOG_NOTICE
    } else {
        libc::LOG_INFO
    };
    // SAFETY: a constant "%s" format with one NUL-terminated string argument.
    unsafe { libc::syslog(priority, c"%s".as_ptr(), message.as_ptr()) };
}
