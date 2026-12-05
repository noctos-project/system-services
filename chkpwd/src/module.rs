// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `pam_noctos_chkpwd`: let an unprivileged program check its own user's
//! password.
//!
//! illumos's `pam_unix_auth` and `pam_unix_account` read `/etc/shadow`
//! themselves and so fail in a process that is not root. This module stands
//! in for them in such a process: it passes the password that PAM has
//! already collected to the set-uid helper `noctos-chkpwd`, which runs the
//! system's real checks. Linux does the same inside `pam_unix` with
//! `unix_chkpwd`.
//!
//! `/etc/pam.conf`, for a service used by a program that runs as the user:
//!
//! ```text
//! SERVICE auth    requisite pam_authtok_get.so.1
//! SERVICE auth    required  /opt/noct/lib/security/$ISA/pam_noctos_chkpwd.so
//! SERVICE account required  /opt/noct/lib/security/$ISA/pam_noctos_chkpwd.so
//! ```
//!
//! Rules:
//!
//! - **auth** succeeds when the helper accepts the password. Only the
//!   caller's own account (its real uid) can be checked: any other user name
//!   is refused.
//! - **account** returns what the helper's account step said during auth. If
//!   auth did not run through this module, it refuses: the module never
//!   approves an account by itself.
//! - There is no special case for a privileged caller. A lock screen run by
//!   root checks root's password like anyone's. A root program that
//!   authenticates *other* users (a login daemon) is refused: it must use
//!   the system's own modules. The module never returns `PAM_IGNORE` from
//!   auth or account: where it is the only verifier in a stack, "no
//!   opinion" would let any password pass.
//!
//! The module takes no options.

#[path = "shared.rs"]
mod shared;

use shared::*;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

const IDENT: &CStr = c"pam_noctos_chkpwd";

/// Where the helper is installed. A build for another prefix sets
/// `NOCTOS_CHKPWD_HELPER`.
const HELPER: &str = match option_env!("NOCTOS_CHKPWD_HELPER") {
    Some(path) => path,
    None => "/opt/noct/libexec/noctos-chkpwd",
};

/// The name under which auth leaves the account step's answer for
/// `pam_sm_acct_mgmt`.
const DATA_NAME: &CStr = c"noctos_chkpwd_account";

/// Run the helper with the password on its standard input.
fn run_helper(password: &[u8]) -> Option<i32> {
    let mut child = match Command::new(HELPER)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            log(IDENT, libc::LOG_ERR, &format!("cannot run {HELPER}: {e}"));
            return None;
        }
    };
    // A password fits the pipe's buffer, so this does not block. Dropping
    // the handle closes the pipe, which ends the helper's read.
    let written = child.stdin.take().map(|mut pipe| pipe.write_all(password));
    let status = match child.wait() {
        Ok(status) => status,
        Err(e) => {
            log(IDENT, libc::LOG_ERR, &format!("cannot wait for {HELPER}: {e}"));
            return None;
        }
    };
    if !matches!(written, Some(Ok(()))) {
        log(IDENT, libc::LOG_ERR, "could not pass the password to the helper");
        return None;
    }
    match status.code() {
        Some(code) => Some(code),
        None => {
            log(
                IDENT,
                libc::LOG_ERR,
                &format!("{HELPER} was killed by signal {}", status.signal().unwrap_or(0)),
            );
            None
        }
    }
}

fn authenticate(pamh: *mut PamHandle) -> c_int {
    let mut item: *const c_void = std::ptr::null();
    if unsafe { pam_get_item(pamh, PAM_USER, &mut item) } != PAM_SUCCESS || item.is_null() {
        return PAM_USER_UNKNOWN;
    }
    let user = unsafe { CStr::from_ptr(item as *const c_char) };
    let me = unsafe { libc::getuid() };
    match uid_of(user) {
        Some(uid) if uid == me => {}
        Some(_) => {
            log(
                IDENT,
                libc::LOG_NOTICE,
                &format!("uid {me} asked to check {}: refused", user.to_string_lossy()),
            );
            return PAM_PERM_DENIED;
        }
        None => return PAM_USER_UNKNOWN,
    }

    let mut item: *const c_void = std::ptr::null();
    if unsafe { pam_get_item(pamh, PAM_AUTHTOK, &mut item) } != PAM_SUCCESS || item.is_null() {
        log(
            IDENT,
            libc::LOG_ERR,
            "no password collected: pam_authtok_get must come before this module",
        );
        return PAM_SYSTEM_ERR;
    }
    let password = unsafe { CStr::from_ptr(item as *const c_char) }.to_bytes();
    if password.len() >= PAM_MAX_RESP_SIZE {
        return PAM_AUTH_ERR;
    }

    let (result, account) = match run_helper(password) {
        Some(EXIT_PASS) => (PAM_SUCCESS, PAM_SUCCESS),
        Some(EXIT_AUTH_FAILED) => return PAM_AUTH_ERR,
        Some(status)
            if status & EXIT_ACCOUNT != 0
                && (1..=PAM_LAST_CODE).contains(&(status & !EXIT_ACCOUNT)) =>
        {
            (PAM_SUCCESS, status & !EXIT_ACCOUNT)
        }
        Some(status) => {
            log(IDENT, libc::LOG_ERR, &format!("{HELPER} exited with status {status}"));
            return PAM_SYSTEM_ERR;
        }
        None => return PAM_SYSTEM_ERR,
    };
    // Kept as a number in the pointer, plus one so that it is never null.
    let data = (account as usize + 1) as *mut c_void;
    if unsafe { pam_set_data(pamh, DATA_NAME.as_ptr(), data, None) } != PAM_SUCCESS {
        return PAM_SYSTEM_ERR;
    }
    result
}

fn account(pamh: *mut PamHandle) -> c_int {
    let mut data: *const c_void = std::ptr::null();
    if unsafe { pam_get_data(pamh, DATA_NAME.as_ptr(), &mut data) } != PAM_SUCCESS
        || data.is_null()
    {
        log(
            IDENT,
            libc::LOG_ERR,
            "account step without this module's auth step: refused",
        );
        return PAM_PERM_DENIED;
    }
    (data as usize - 1) as c_int
}

/// A panic must not unwind into, or abort, the program that loaded us.
fn guarded(f: impl FnOnce() -> c_int + std::panic::UnwindSafe) -> c_int {
    std::panic::catch_unwind(f).unwrap_or(PAM_SYSTEM_ERR)
}

#[no_mangle]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let pamh = pamh as usize;
    guarded(move || authenticate(pamh as *mut PamHandle))
}

#[no_mangle]
pub extern "C" fn pam_sm_acct_mgmt(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    let pamh = pamh as usize;
    guarded(move || account(pamh as *mut PamHandle))
}

/// There are no credentials to set.
#[no_mangle]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}
