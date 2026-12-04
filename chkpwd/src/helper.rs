// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `noctos-chkpwd`: check the calling user's own password.
//!
//! illumos's password modules read `/etc/shadow` themselves, so a program
//! that runs as an ordinary user (a lock screen) cannot check a password
//! through PAM. Linux has `unix_chkpwd` for this; this is the illumos
//! counterpart. It is installed set-uid root and is run by the PAM module
//! `pam_noctos_chkpwd`, not by people.
//!
//! What it does, and all it does:
//!
//! - it takes **no arguments**; the account is always the caller's own (the
//!   real uid), and the PAM service is fixed (`noctos-chkpwd`);
//! - it reads one password from standard input, which must not be a
//!   terminal, up to the first NUL byte or the end of input;
//! - as root it runs PAM's password step and then its account step for that
//!   account, so the system's own rules apply (failed-login counting,
//!   expiry, whatever repository the account lives in);
//! - it answers with its exit status only (see `shared.rs`), and waits a
//!   moment before reporting a wrong password.

#[path = "shared.rs"]
mod shared;

use shared::*;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::io::Read;

const IDENT: &CStr = c"noctos-chkpwd";
/// The PAM service whose rules the check follows. Without lines of its own
/// in `/etc/pam.conf` it follows `other`.
const SERVICE: &CStr = c"noctos-chkpwd";
/// How long a wrong password takes, so that the helper is a slow oracle.
const FAILURE_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// The conversation: the password for a hidden prompt, nothing for messages,
/// and a refusal for a prompt that wants anything else.
unsafe extern "C" fn converse(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    if num_msg <= 0 || num_msg > PAM_MAX_NUM_MSG || msg.is_null() || resp.is_null() {
        return PAM_CONV_ERR;
    }
    let password = appdata as *const c_char;
    let n = num_msg as usize;
    // PAM frees the replies with free(3C).
    let replies = libc::calloc(n, std::mem::size_of::<PamResponse>()) as *mut PamResponse;
    if replies.is_null() {
        return PAM_BUF_ERR;
    }
    let messages = *msg;
    let mut result = PAM_SUCCESS;
    for i in 0..n {
        match (*messages.add(i)).msg_style {
            PAM_PROMPT_ECHO_OFF => {
                let copy = libc::strdup(password);
                if copy.is_null() {
                    result = PAM_BUF_ERR;
                    break;
                }
                (*replies.add(i)).resp = copy;
            }
            PAM_PROMPT_ECHO_ON => {
                // A question other than the password: there is nobody to ask.
                result = PAM_CONV_ERR;
                break;
            }
            _ => {}
        }
    }
    if result != PAM_SUCCESS {
        for i in 0..n {
            let r = (*replies.add(i)).resp;
            if !r.is_null() {
                wipe(std::slice::from_raw_parts_mut(r as *mut u8, libc::strlen(r)));
                libc::free(r as *mut c_void);
            }
        }
        libc::free(replies as *mut c_void);
        return result;
    }
    *resp = replies;
    PAM_SUCCESS
}

/// Read the password: up to the first NUL or the end of input. `None` when
/// it is too long or cannot be read. The buffer keeps a terminating NUL.
fn read_password(buf: &mut [u8; PAM_MAX_RESP_SIZE]) -> Option<()> {
    let mut stdin = std::io::stdin().lock();
    let mut len = 0;
    loop {
        if len == buf.len() {
            // No room left for the terminator: too long.
            return None;
        }
        match stdin.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(nul) = buf[len..len + n].iter().position(|&b| b == 0) {
                    len += nul;
                    break;
                }
                len += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    if len == buf.len() {
        return None;
    }
    buf[len..].fill(0);
    Some(())
}

fn check(user: &CStr, password: &[u8; PAM_MAX_RESP_SIZE]) -> i32 {
    let conv = PamConv {
        conv: Some(converse),
        appdata_ptr: password.as_ptr() as *mut c_void,
    };
    let mut pamh: *mut PamHandle = std::ptr::null_mut();
    let rc = unsafe { pam_start(SERVICE.as_ptr(), user.as_ptr(), &conv, &mut pamh) };
    if rc != PAM_SUCCESS || pamh.is_null() {
        log(IDENT, libc::LOG_ERR, &format!("pam_start failed ({rc})"));
        return EXIT_ERROR;
    }
    // Who asked: the same user. Some account modules look at it.
    unsafe { pam_set_item(pamh, PAM_RUSER, user.as_ptr() as *const c_void) };

    let auth = unsafe { pam_authenticate(pamh, 0) };
    if auth != PAM_SUCCESS {
        unsafe { pam_end(pamh, auth) };
        log(
            IDENT,
            libc::LOG_NOTICE,
            &format!("password check failed for {} (PAM code {auth})", user.to_string_lossy()),
        );
        return EXIT_AUTH_FAILED;
    }
    let acct = unsafe { pam_acct_mgmt(pamh, 0) };
    unsafe { pam_end(pamh, acct) };
    if acct == PAM_SUCCESS {
        return EXIT_PASS;
    }
    log(
        IDENT,
        libc::LOG_NOTICE,
        &format!("account check refused {} (PAM code {acct})", user.to_string_lossy()),
    );
    if (1..=PAM_LAST_CODE).contains(&acct) {
        EXIT_ACCOUNT | acct
    } else {
        EXIT_ERROR
    }
}

fn main() {
    // Nothing from the caller's environment is wanted. (The run-time linker
    // already ignores its own variables for a set-uid program.)
    let names: Vec<_> = std::env::vars_os().map(|(k, _)| k).collect();
    for name in names {
        std::env::remove_var(name);
    }

    let uid = unsafe { libc::getuid() };
    if std::env::args_os().count() != 1 {
        log(IDENT, libc::LOG_NOTICE, &format!("called with arguments by uid {uid}"));
        std::process::exit(EXIT_ERROR);
    }
    if unsafe { libc::isatty(0) } == 1 {
        eprintln!("noctos-chkpwd: this program is run by the PAM module pam_noctos_chkpwd");
        log(IDENT, libc::LOG_NOTICE, &format!("run on a terminal by uid {uid}"));
        std::process::exit(EXIT_ERROR);
    }
    if unsafe { libc::geteuid() } != 0 {
        log(IDENT, libc::LOG_ERR, "not installed set-uid root");
        std::process::exit(EXIT_ERROR);
    }
    let Some(user) = name_of(uid) else {
        log(IDENT, libc::LOG_ERR, &format!("no account for uid {uid}"));
        std::process::exit(EXIT_ERROR);
    };

    let mut password = [0u8; PAM_MAX_RESP_SIZE];
    let status = match read_password(&mut password) {
        Some(()) => check(&user, &password),
        None => {
            log(IDENT, libc::LOG_NOTICE, &format!("unreadable or over-long input from uid {uid}"));
            EXIT_ERROR
        }
    };
    wipe(&mut password);
    if status == EXIT_AUTH_FAILED {
        std::thread::sleep(FAILURE_DELAY);
    }
    std::process::exit(status);
}
