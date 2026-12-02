// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! The illumos clock interfaces the service needs. The layout and constants
//! of `struct timex` are taken from illumos-gate,
//! `usr/src/uts/common/sys/timex.h`.

use std::ffi::c_int;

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

extern "C" {
    /// `<sys/timex.h>`; with `modes == 0` it only reads the kernel's state.
    fn ntp_adjtime(tx: *mut Timex) -> c_int;
}

/// Whether the kernel considers the clock synchronised (as Linux's
/// `adjtimex`-based check in systemd-timedated does).
pub fn clock_synchronized() -> bool {
    let mut tx = Timex::default();
    // SAFETY: `tx` is a valid, zeroed `struct timex`; modes 0 means read only.
    let state = unsafe { ntp_adjtime(&mut tx) };
    state >= 0 && state != TIME_ERROR && tx.status & STA_UNSYNC == 0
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
