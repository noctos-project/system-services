// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! What every NoctOS system service needs: who is calling, whether they may,
//! and a place to log.
//!
//! The services are started by the system bus, which tells them the caller's
//! uid; whether that user may do something is answered by illumos RBAC
//! (`chkauthattr(3SECDB)`), the native counterpart of polkit's checks.

use std::ffi::{c_char, c_int, CStr, CString};

use zbus::message::Header;
use zbus::names::BusName;
use zbus::{fdo, Connection};

#[cfg_attr(target_os = "illumos", link(name = "secdb"))]
extern "C" {
    /// `<auth_attr.h>`: 1 if `user` holds authorisation `auth`, else 0.
    fn chkauthattr(auth: *const c_char, user: *const c_char) -> c_int;
}

/// Whether `user` holds the RBAC authorisation `auth` (`chkauthattr(3SECDB)`).
pub fn has_authorization(auth: &str, user: &str) -> bool {
    let (Ok(auth), Ok(user)) = (CString::new(auth), CString::new(user)) else {
        return false;
    };
    // SAFETY: both pointers are valid NUL-terminated strings for the call.
    unsafe { chkauthattr(auth.as_ptr(), user.as_ptr()) == 1 }
}

/// The login name of `uid`, from the password database.
pub fn user_name(uid: u32) -> Option<String> {
    passwd(uid).map(|p| p.name)
}

/// The password-database entry of a user, as far as the services need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passwd {
    pub name: String,
    pub gid: u32,
}

/// The password-database entry of `uid`.
pub fn passwd(uid: u32) -> Option<Passwd> {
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
    let name = unsafe { CStr::from_ptr(pwd.pw_name) };
    Some(Passwd {
        name: name.to_str().ok()?.to_owned(),
        gid: pwd.pw_gid as u32,
    })
}

/// The uid of the bus connection that sent the message with this header.
pub async fn caller_uid(conn: &Connection, header: &Header<'_>) -> fdo::Result<u32> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("caller unknown".into()))?;
    let dbus = fdo::DBusProxy::new(conn).await?;
    dbus.get_connection_unix_user(BusName::Unique(sender.to_owned()))
        .await
}

/// The process id of the bus connection that sent the message.
pub async fn caller_pid(conn: &Connection, header: &Header<'_>) -> fdo::Result<u32> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("caller unknown".into()))?;
    let dbus = fdo::DBusProxy::new(conn).await?;
    dbus.get_connection_unix_process_id(BusName::Unique(sender.to_owned()))
        .await
}

/// Whether the user with this uid may do what `auth` guards: root always,
/// anyone else only with the authorisation.
pub fn uid_is_authorized(uid: u32, auth: &str) -> bool {
    uid == 0 || user_name(uid).is_some_and(|user| has_authorization(auth, &user))
}

/// Refuse unless the caller is root or holds the authorisation `auth`.
/// Both outcomes are logged (not for root).
pub async fn authorize(
    conn: &Connection,
    header: &Header<'_>,
    action: &str,
    auth: &str,
) -> fdo::Result<()> {
    let uid = caller_uid(conn, header).await?;
    if uid == 0 {
        return Ok(());
    }
    let Some(user) = user_name(uid) else {
        return Err(fdo::Error::AccessDenied(format!(
            "uid {uid} has no user name"
        )));
    };
    if has_authorization(auth, &user) {
        log(true, &format!("{action} allowed for {user} ({auth})"));
        Ok(())
    } else {
        log(true, &format!("{action} refused for {user}: no {auth}"));
        Err(fdo::Error::AccessDenied(format!(
            "{action} requires the authorization {auth}"
        )))
    }
}

/// Open the system log as `<ident>[pid]`, facility `daemon`. The bus starts a
/// service with its standard streams on `/dev/null`, so syslog is the only
/// place its messages can go.
pub fn open_log(ident: &'static CStr) {
    // SAFETY: the identifier is a static NUL-terminated string, as
    // `openlog(3C)` requires (it keeps the pointer).
    unsafe { libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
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

/// When an on-demand service was last used and how many calls are in
/// progress, so that it can leave once nobody has needed it for a while.
pub struct Activity {
    last: std::sync::Mutex<std::time::Instant>,
    busy: std::sync::atomic::AtomicUsize,
    idle_after: std::time::Duration,
}

/// A call in progress; ends when dropped.
pub struct Busy<'a>(&'a Activity);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0
            .busy
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Activity {
    /// The service counts as idle after `idle_after` without use.
    pub fn new(idle_after: std::time::Duration) -> Self {
        Self {
            last: std::sync::Mutex::new(std::time::Instant::now()),
            busy: std::sync::atomic::AtomicUsize::new(0),
            idle_after,
        }
    }

    /// Note a use that takes no time (a property read).
    pub fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
    }

    /// Note a call that is in progress until the result is dropped.
    pub fn busy(&self) -> Busy<'_> {
        self.busy.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.touch();
        Busy(self)
    }

    /// No call in progress and none for the idle time.
    pub fn idle(&self) -> bool {
        self.busy.load(std::sync::atomic::Ordering::SeqCst) == 0
            && self
                .last
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed()
                >= self.idle_after
    }
}

/// Replace `path` with `contents`, keeping its owner and mode; the file never
/// exists half-written. A missing file is created as root's, mode 0644.
pub fn replace_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    let meta = fs::metadata(path).ok();
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.noctos-new"));
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mode = meta.as_ref().map_or(0o644, |m| m.mode() & 0o7777);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        if let Some(meta) = &meta {
            std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
        }
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
