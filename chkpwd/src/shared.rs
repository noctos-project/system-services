// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! What the module and the helper share: the part of the PAM interface they
//! use, and the meaning of the helper's exit status.
//!
//! The numbers are illumos's, from `<security/pam_appl.h>`. They differ from
//! Linux-PAM's.

#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void};

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_SYSTEM_ERR: c_int = 4;
pub const PAM_BUF_ERR: c_int = 5;
pub const PAM_CONV_ERR: c_int = 6;
pub const PAM_PERM_DENIED: c_int = 7;
pub const PAM_AUTH_ERR: c_int = 9;
pub const PAM_USER_UNKNOWN: c_int = 13;
pub const PAM_IGNORE: c_int = 25;
/// The largest return code in the header (`PAM_TOTAL_ERRNUM` is 28).
pub const PAM_LAST_CODE: c_int = 27;

pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub const PAM_PROMPT_ECHO_ON: c_int = 2;

pub const PAM_USER: c_int = 2;
pub const PAM_AUTHTOK: c_int = 6;
pub const PAM_RUSER: c_int = 8;

pub const PAM_MAX_NUM_MSG: c_int = 32;
/// A password longer than this (with its terminator) is refused.
pub const PAM_MAX_RESP_SIZE: usize = 512;

#[repr(C)]
pub struct PamHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct PamMessage {
    pub msg_style: c_int,
    pub msg: *mut c_char,
}

#[repr(C)]
pub struct PamResponse {
    pub resp: *mut c_char,
    pub resp_retcode: c_int,
}

/// illumos hands the conversation a pointer to a pointer to an *array* of
/// messages (Linux-PAM: an array of pointers). The two agree for one message.
pub type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

#[repr(C)]
pub struct PamConv {
    pub conv: Option<ConvFn>,
    pub appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
extern "C" {
    pub fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut PamHandle,
    ) -> c_int;
    pub fn pam_end(pamh: *mut PamHandle, status: c_int) -> c_int;
    pub fn pam_authenticate(pamh: *mut PamHandle, flags: c_int) -> c_int;
    pub fn pam_acct_mgmt(pamh: *mut PamHandle, flags: c_int) -> c_int;
    pub fn pam_set_item(pamh: *mut PamHandle, item: c_int, value: *const c_void) -> c_int;
    pub fn pam_get_item(pamh: *const PamHandle, item: c_int, value: *mut *const c_void) -> c_int;
    pub fn pam_set_data(
        pamh: *mut PamHandle,
        name: *const c_char,
        data: *mut c_void,
        cleanup: Option<unsafe extern "C" fn(*mut PamHandle, *mut c_void, c_int)>,
    ) -> c_int;
    pub fn pam_get_data(
        pamh: *const PamHandle,
        name: *const c_char,
        data: *mut *const c_void,
    ) -> c_int;
}

// The helper's exit status.

/// The password is right and the account may be used.
pub const EXIT_PASS: i32 = 0;
/// The password is wrong (or the password step failed in any other way).
pub const EXIT_AUTH_FAILED: i32 = 1;
/// The helper could not do its work (bad invocation, no such account, PAM
/// could not start).
pub const EXIT_ERROR: i32 = 2;
/// The password is right but the account step refused: the status is this
/// bit plus PAM's return code from `pam_acct_mgmt` (1 to `PAM_LAST_CODE`).
pub const EXIT_ACCOUNT: i32 = 0x40;

/// Overwrite a buffer that held a password.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // Volatile, so that the compiler keeps the writes to a buffer that is
        // not read again.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

/// One line to syslog's `auth` facility.
pub fn log(ident: &'static std::ffi::CStr, priority: c_int, message: &str) {
    let Ok(message) = std::ffi::CString::new(message) else {
        return;
    };
    unsafe {
        libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_AUTH);
        libc::syslog(priority, c"%s".as_ptr(), message.as_ptr());
        libc::closelog();
    }
}

/// The login name and uid of an account, by name.
pub fn uid_of(name: &std::ffi::CStr) -> Option<libc::uid_t> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    (rc == 0 && !found.is_null()).then_some(pw.pw_uid)
}

/// The login name of a uid.
pub fn name_of(uid: libc::uid_t) -> Option<std::ffi::CString> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pw.pw_name.is_null() {
        return None;
    }
    Some(unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }.to_owned())
}
