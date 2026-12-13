// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `noctos-logind`: a provider of `org.freedesktop.login1` for illumos.
//!
//! Desktop software asks logind who is logged in, and asks it to power the
//! machine off, restart it, or lock a session. This service answers those
//! questions from what illumos already has:
//!
//! - **sessions** are the logins in the system's `utmpx` database (what
//!   `who(1)` prints); a login on the console or a virtual terminal is a
//!   local session on the one seat, `seat0`;
//! - **power off and restart** run `shutdown(8)`, for root and for users who
//!   hold the RBAC authorisation `solaris.system.shutdown`, which illumos
//!   gives to whoever is logged in at the console (the "Console User"
//!   profile);
//! - **suspend and hibernate** are reported as not available.
//!
//! The system bus starts the service on first use. It then stays, because
//! clients wait for its signals (a lock screen waits for `Lock`).
//!
//! Not provided: device hand-over (illumos's `logindevperm` does that at
//! login), inhibitor enforcement (locks are handed out and recorded only),
//! the `self` object paths, multi-seat. The session path `auto` (the
//! caller's own session) answers properties only.
//!
//! **For polkit** the service also answers under ConsoleKit's name: polkit,
//! built for ConsoleKit where there is no systemd, asks
//! `org.freedesktop.ConsoleKit.Manager.GetSessionForUnixProcess` and reads
//! the key file `/var/run/ConsoleKit/database` to learn whether a session is
//! local and active. Both are served from the same list of logins.

use std::collections::BTreeMap;
use std::ffi::c_char;
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use logind::{
    can_answer, ck_database, ck_session_path, login_of, parse_psinfo, session_path, user_path,
    Login, BUS_NAME, CK_BUS_NAME, CK_DATABASE, CK_DATABASE_DIR, CK_MANAGER_PATH, MANAGER_PATH,
    NOT_AVAILABLE, SEAT_ID, SEAT_PATH,
};
use noctos_service::{caller_pid, caller_uid, passwd, uid_is_authorized};
use tokio::process::Command;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::OwnedObjectPath;
use zbus::{fdo, interface, Connection};

/// The RBAC authorisation for powering off and restarting.
const AUTH_SHUTDOWN: &str = "solaris.system.shutdown";
const SHUTDOWN: &str = "/usr/sbin/shutdown";
/// Where a user's runtime directory is: `pam_xdg` makes
/// `/var/run/user/<uid>` at login (console and ssh).
const RUNTIME_DIR_PREFIX: &str = "/var/run/user/";

/// A change, a refusal or a failure: `daemon.notice`.
macro_rules! log {
    ($($arg:tt)*) => { noctos_service::log(true, &format!($($arg)*)) };
}

/// Routine progress: `daemon.info`.
macro_rules! info {
    ($($arg:tt)*) => { noctos_service::log(false, &format!($($arg)*)) };
}

fn path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s).expect("object paths are built from fixed text and digits")
}

fn not_supported(what: &str) -> fdo::Error {
    fdo::Error::NotSupported(format!("{what} is not supported on this system"))
}

/// A fixed-size, possibly unterminated C character array as text.
fn field(chars: &[c_char]) -> String {
    let bytes: Vec<u8> = chars
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `getutxent(3C)` keeps its position in static storage.
static UTMPX: StdMutex<()> = StdMutex::new(());

/// The logins the system records now (`utmpx` entries of type
/// `USER_PROCESS`).
fn read_logins() -> Vec<Login> {
    let _guard = UTMPX.lock().unwrap_or_else(|e| e.into_inner());
    let mut logins = Vec::new();
    // SAFETY: the utmpx functions are called under the lock above; each
    // returned pointer is read before the next call.
    unsafe {
        libc::setutxent();
        loop {
            let entry = libc::getutxent();
            if entry.is_null() {
                break;
            }
            let entry = &*entry;
            if entry.ut_type as i32 != libc::USER_PROCESS as i32 || entry.ut_pid <= 0 {
                continue;
            }
            let since_usec =
                (entry.ut_tv.tv_sec as i64 * 1_000_000 + entry.ut_tv.tv_usec as i64).max(0) as u64;
            logins.push(Login {
                leader: entry.ut_pid as u32,
                user: field(&entry.ut_user),
                line: field(&entry.ut_line),
                host: field(&entry.ut_host),
                since_usec,
            });
        }
        libc::endutxent();
    }
    logins
}

/// A process and its parents, nearest first, from `/proc/<pid>/psinfo`.
fn ancestors(pid: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut next = pid;
    while next > 1 && chain.len() < 64 {
        chain.push(next);
        let Some(info) = fs::read(format!("/proc/{next}/psinfo"))
            .ok()
            .and_then(|b| parse_psinfo(&b))
        else {
            break;
        };
        next = info.ppid;
    }
    chain
}

/// The real uid of a process.
fn uid_of(pid: u32) -> Option<u32> {
    fs::read(format!("/proc/{pid}/psinfo"))
        .ok()
        .and_then(|b| parse_psinfo(&b))
        .map(|info| info.uid)
}

/// What the service knows; shared by all its bus objects.
#[derive(Default)]
struct Registry {
    /// Sessions by id, as last read from `utmpx`.
    sessions: BTreeMap<String, Login>,
    /// The write ends of the pipes handed out as inhibitor locks.
    inhibitors: Vec<(String, OwnedFd)>,
    /// ConsoleKit's database as last written, and the file time it got.
    ck_written: Option<(String, SystemTime)>,
}

type Shared = Arc<StdMutex<Registry>>;

fn uid_by_name(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0 as c_char; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the given lengths.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some(pwd.pw_uid as u32)
}

fn sessions_of(reg: &Registry, uid: Option<u32>) -> Vec<(String, OwnedObjectPath)> {
    reg.sessions
        .values()
        .filter(|l| match uid {
            Some(uid) => uid_by_name(&l.user) == Some(uid),
            None => l.is_local(),
        })
        .map(|l| (l.id(), path(&session_path(&l.id()))))
        .collect()
}

/// Write ConsoleKit's session database if the sessions differ from what the
/// file holds. polkit re-reads the file only when its modification time (in
/// whole seconds) has changed, so a rewrite within the same second gets a
/// time one second later.
fn write_ck_database(shared: &Shared) {
    let mut reg = shared.lock().unwrap_or_else(|e| e.into_inner());
    let sessions: Vec<(String, u32, bool)> = reg
        .sessions
        .values()
        .filter_map(|l| Some((l.id(), uid_by_name(&l.user)?, l.is_local())))
        .collect();
    let text = ck_database(&sessions);
    let present = fs::metadata(CK_DATABASE).is_ok();
    if present && reg.ck_written.as_ref().is_some_and(|(t, _)| *t == text) {
        return;
    }
    let tmp = format!("{CK_DATABASE_DIR}/.database.noctos-new");
    let written = (|| -> std::io::Result<SystemTime> {
        fs::create_dir_all(CK_DATABASE_DIR)?;
        fs::set_permissions(CK_DATABASE_DIR, fs::Permissions::from_mode(0o755))?;
        fs::write(&tmp, &text)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
        let mut time = SystemTime::now();
        if let Some((_, last)) = reg.ck_written {
            let secs = |t: SystemTime| {
                t.duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            };
            if secs(time) <= secs(last) {
                time = last + Duration::from_secs(1);
            }
        }
        fs::File::options()
            .write(true)
            .open(&tmp)?
            .set_modified(time)?;
        fs::rename(&tmp, CK_DATABASE)?;
        Ok(time)
    })();
    match written {
        Ok(time) => reg.ck_written = Some((text, time)),
        Err(e) => log!("cannot write {CK_DATABASE}: {e}"),
    }
}

/// Bring the bus objects in line with `utmpx`: one `Session` object per
/// login, one `User` object per logged-in user; announce what changed.
async fn refresh(conn: &Connection, shared: &Shared) -> zbus::Result<()> {
    let now: BTreeMap<String, Login> = read_logins().into_iter().map(|l| (l.id(), l)).collect();
    let (added, removed): (Vec<Login>, Vec<Login>) = {
        let mut reg = shared.lock().unwrap_or_else(|e| e.into_inner());
        let added = now
            .values()
            .filter(|l| !reg.sessions.contains_key(&l.id()))
            .cloned()
            .collect();
        let removed = reg
            .sessions
            .values()
            .filter(|l| !now.contains_key(&l.id()))
            .cloned()
            .collect();
        reg.sessions = now;
        (added, removed)
    };
    let server = conn.object_server();
    let manager = SignalEmitter::new(conn, MANAGER_PATH)?;
    for login in removed {
        let p = session_path(&login.id());
        let _ = server.remove::<Session, _>(p.as_str()).await;
        let _ = Manager::session_removed(&manager, &login.id(), path(&p)).await;
        info!(
            "session {} of {} on {} ended",
            login.id(),
            login.user,
            login.line
        );
        if let Some(uid) = uid_by_name(&login.user) {
            let left = {
                let reg = shared.lock().unwrap_or_else(|e| e.into_inner());
                !sessions_of(&reg, Some(uid)).is_empty()
            };
            if !left {
                let _ = server.remove::<User, _>(user_path(uid).as_str()).await;
            }
        }
    }
    for login in added {
        let p = session_path(&login.id());
        let uid = uid_by_name(&login.user).unwrap_or(u32::MAX);
        let session = Session {
            login: login.clone(),
            uid,
            locked: Arc::new(AtomicBool::new(false)),
            kind: StdMutex::new("tty"),
        };
        // `None`: registered now (`Some` hands the object back: it existed).
        if server.at(p.as_str(), session).await?.is_none() {
            let _ = Manager::session_new(&manager, &login.id(), path(&p)).await;
            info!("session {} of {} on {}", login.id(), login.user, login.line);
        }
        if uid != u32::MAX {
            let user = User {
                uid,
                shared: shared.clone(),
            };
            let _ = server.at(user_path(uid).as_str(), user).await;
        }
    }
    write_ck_database(shared);
    Ok(())
}

/// Refuse unless the caller is root or the user the session belongs to.
async fn authorize_owner(
    conn: &Connection,
    header: &Header<'_>,
    session_uid: u32,
    action: &str,
) -> fdo::Result<()> {
    let uid = caller_uid(conn, header).await?;
    if uid == 0 || uid == session_uid {
        Ok(())
    } else {
        log!("{action} refused for uid {uid}: not the session's user");
        Err(fdo::Error::AccessDenied(format!(
            "{action} is for the session's user"
        )))
    }
}

async fn emit_lock(conn: &Connection, id: &str, lock: bool) -> fdo::Result<()> {
    let p = session_path(id);
    let emitter =
        SignalEmitter::new(conn, p.as_str()).map_err(|e| fdo::Error::Failed(e.to_string()))?;
    let sent = if lock {
        Session::lock(&emitter).await
    } else {
        Session::unlock(&emitter).await
    };
    sent.map_err(|e| fdo::Error::Failed(e.to_string()))?;
    info!(
        "session {id}: {} requested",
        if lock { "lock" } else { "unlock" }
    );
    Ok(())
}

/// The login a process belongs to, from the sessions as last read.
fn login_of_pid(shared: &Shared, pid: u32) -> Option<Login> {
    let user = uid_of(pid)
        .and_then(passwd)
        .map(|p| p.name)
        .unwrap_or_default();
    let logins: Vec<Login> = {
        let reg = shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.sessions.values().cloned().collect()
    };
    login_of(&logins, &ancestors(pid), &user).cloned()
}

struct Manager {
    shared: Shared,
    shutting_down: AtomicBool,
}

impl Manager {
    fn session(&self, id: &str) -> fdo::Result<Login> {
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.sessions
            .get(id)
            .cloned()
            .ok_or_else(|| fdo::Error::Failed(format!("No session '{id}' known")))
    }

    /// Power off (`-i 5`) or restart (`-i 6`) through `shutdown(8)`.
    async fn shutdown(
        &self,
        conn: &Connection,
        header: &Header<'_>,
        emitter: &SignalEmitter<'_>,
        action: &str,
        init_state: &str,
    ) -> fdo::Result<()> {
        noctos_service::authorize(conn, header, action, AUTH_SHUTDOWN).await?;
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = Self::prepare_for_shutdown(emitter, true).await;
        log!("{action}: running {SHUTDOWN} -y -g 0 -i {init_state}");
        let spawned = Command::new(SHUTDOWN)
            .args(["-y", "-g", "0", "-i", init_state])
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match spawned {
            Ok(_child) => Ok(()),
            Err(e) => {
                self.shutting_down.store(false, Ordering::SeqCst);
                let _ = Self::prepare_for_shutdown(emitter, false).await;
                log!("{action} failed: {SHUTDOWN}: {e}");
                Err(fdo::Error::Failed(format!("{SHUTDOWN}: {e}")))
            }
        }
    }

    async fn can_shutdown(&self, conn: &Connection, header: &Header<'_>) -> fdo::Result<String> {
        let uid = caller_uid(conn, header).await?;
        Ok(can_answer(uid_is_authorized(uid, AUTH_SHUTDOWN)).to_owned())
    }
}

#[interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    async fn get_session(
        &self,
        #[zbus(connection)] conn: &Connection,
        session_id: String,
    ) -> fdo::Result<OwnedObjectPath> {
        let _ = refresh(conn, &self.shared).await;
        self.session(&session_id)?;
        Ok(path(&session_path(&session_id)))
    }

    #[zbus(name = "GetSessionByPID")]
    async fn get_session_by_pid(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        pid: u32,
    ) -> fdo::Result<OwnedObjectPath> {
        let _ = refresh(conn, &self.shared).await;
        let pid = if pid == 0 {
            caller_pid(conn, &header).await?
        } else {
            pid
        };
        match login_of_pid(&self.shared, pid) {
            Some(login) => Ok(path(&session_path(&login.id()))),
            None => Err(fdo::Error::Failed(format!(
                "PID {pid} does not belong to any known session"
            ))),
        }
    }

    async fn get_user(
        &self,
        #[zbus(connection)] conn: &Connection,
        uid: u32,
    ) -> fdo::Result<OwnedObjectPath> {
        let _ = refresh(conn, &self.shared).await;
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if sessions_of(&reg, Some(uid)).is_empty() {
            return Err(fdo::Error::Failed(format!(
                "User ID {uid} is not logged in or lingering"
            )));
        }
        Ok(path(&user_path(uid)))
    }

    async fn get_seat(&self, seat_id: String) -> fdo::Result<OwnedObjectPath> {
        if seat_id == SEAT_ID {
            Ok(path(SEAT_PATH))
        } else {
            Err(fdo::Error::Failed(format!("No seat '{seat_id}' known")))
        }
    }

    /// `a(susso)`: session id, uid, user name, seat id, session object.
    async fn list_sessions(
        &self,
        #[zbus(connection)] conn: &Connection,
    ) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        let _ = refresh(conn, &self.shared).await;
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.sessions
            .values()
            .map(|l| {
                (
                    l.id(),
                    uid_by_name(&l.user).unwrap_or(u32::MAX),
                    l.user.clone(),
                    if l.is_local() {
                        SEAT_ID.to_owned()
                    } else {
                        String::new()
                    },
                    path(&session_path(&l.id())),
                )
            })
            .collect()
    }

    /// `a(uso)`: uid, user name, user object.
    async fn list_users(
        &self,
        #[zbus(connection)] conn: &Connection,
    ) -> Vec<(u32, String, OwnedObjectPath)> {
        let _ = refresh(conn, &self.shared).await;
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let mut users: BTreeMap<u32, String> = BTreeMap::new();
        for l in reg.sessions.values() {
            if let Some(uid) = uid_by_name(&l.user) {
                users.insert(uid, l.user.clone());
            }
        }
        users
            .into_iter()
            .map(|(uid, name)| (uid, name, path(&user_path(uid))))
            .collect()
    }

    /// `a(so)`: seat id, seat object.
    async fn list_seats(&self) -> Vec<(String, OwnedObjectPath)> {
        vec![(SEAT_ID.to_owned(), path(SEAT_PATH))]
    }

    async fn lock_session(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: String,
    ) -> fdo::Result<()> {
        let _ = refresh(conn, &self.shared).await;
        let login = self.session(&session_id)?;
        let uid = uid_by_name(&login.user).unwrap_or(u32::MAX);
        authorize_owner(conn, &header, uid, "LockSession").await?;
        emit_lock(conn, &session_id, true).await
    }

    async fn unlock_session(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        session_id: String,
    ) -> fdo::Result<()> {
        let _ = refresh(conn, &self.shared).await;
        let login = self.session(&session_id)?;
        let uid = uid_by_name(&login.user).unwrap_or(u32::MAX);
        authorize_owner(conn, &header, uid, "UnlockSession").await?;
        emit_lock(conn, &session_id, false).await
    }

    /// Lock every session the caller owns (all of them for root).
    async fn lock_sessions(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<()> {
        let _ = refresh(conn, &self.shared).await;
        let caller = caller_uid(conn, &header).await?;
        let logins: Vec<Login> = {
            let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            reg.sessions.values().cloned().collect()
        };
        for login in logins {
            if caller == 0 || uid_by_name(&login.user) == Some(caller) {
                emit_lock(conn, &login.id(), true).await?;
            }
        }
        Ok(())
    }

    async fn power_off(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        _interactive: bool,
    ) -> fdo::Result<()> {
        self.shutdown(conn, &header, &emitter, "PowerOff", "5")
            .await
    }

    async fn reboot(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        _interactive: bool,
    ) -> fdo::Result<()> {
        self.shutdown(conn, &header, &emitter, "Reboot", "6").await
    }

    async fn suspend(&self, _interactive: bool) -> fdo::Result<()> {
        Err(not_supported("Suspend"))
    }

    async fn hibernate(&self, _interactive: bool) -> fdo::Result<()> {
        Err(not_supported("Hibernate"))
    }

    async fn hybrid_sleep(&self, _interactive: bool) -> fdo::Result<()> {
        Err(not_supported("HybridSleep"))
    }

    async fn suspend_then_hibernate(&self, _interactive: bool) -> fdo::Result<()> {
        Err(not_supported("SuspendThenHibernate"))
    }

    async fn can_power_off(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        self.can_shutdown(conn, &header).await
    }

    async fn can_reboot(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<String> {
        self.can_shutdown(conn, &header).await
    }

    async fn can_suspend(&self) -> String {
        NOT_AVAILABLE.to_owned()
    }

    async fn can_hibernate(&self) -> String {
        NOT_AVAILABLE.to_owned()
    }

    async fn can_hybrid_sleep(&self) -> String {
        NOT_AVAILABLE.to_owned()
    }

    async fn can_suspend_then_hibernate(&self) -> String {
        NOT_AVAILABLE.to_owned()
    }

    async fn can_reboot_to_firmware_setup(&self) -> String {
        NOT_AVAILABLE.to_owned()
    }

    async fn set_reboot_to_firmware_setup(&self, _enable: bool) -> fdo::Result<()> {
        Err(not_supported("SetRebootToFirmwareSetup"))
    }

    /// Hand out an inhibitor lock: the read end of a pipe, as logind does.
    /// The lock is recorded but nothing is delayed or blocked by it.
    async fn inhibit(
        &self,
        what: String,
        who: String,
        why: String,
        mode: String,
    ) -> fdo::Result<zbus::OwnedFd> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid array of two ints.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(fdo::Error::Failed(format!(
                "pipe: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: both descriptors were just created and are owned here.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        info!("inhibitor lock ({what}, {mode}) for {who}: {why}");
        let mut reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.inhibitors.push((format!("{what}:{who}"), write));
        Ok(zbus::OwnedFd::from(read))
    }

    #[zbus(signal)]
    async fn session_new(
        emitter: &SignalEmitter<'_>,
        session_id: &str,
        object_path: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn session_removed(
        emitter: &SignalEmitter<'_>,
        session_id: &str,
        object_path: OwnedObjectPath,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn prepare_for_shutdown(emitter: &SignalEmitter<'_>, start: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn prepare_for_sleep(emitter: &SignalEmitter<'_>, start: bool) -> zbus::Result<()>;

    #[zbus(property)]
    fn idle_hint(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn idle_since_hint(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn idle_since_hint_monotonic(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn preparing_for_shutdown(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    #[zbus(property)]
    fn preparing_for_sleep(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn docked(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn lid_closed(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn on_external_power(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn reboot_to_firmware_setup(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn kill_user_processes(&self) -> bool {
        false
    }

    #[zbus(property, name = "NCurrentSessions")]
    fn n_current_sessions(&self) -> u64 {
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.sessions.len() as u64
    }
}

struct Session {
    login: Login,
    uid: u32,
    locked: Arc<AtomicBool>,
    /// What runs in the login, as told through `SetType`; `tty` until then.
    kind: StdMutex<&'static str>,
}

/// The session types logind knows.
const SESSION_TYPES: [&str; 6] = ["unspecified", "tty", "x11", "wayland", "mir", "web"];

#[interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(name = "Lock")]
    async fn lock_method(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<()> {
        authorize_owner(conn, &header, self.uid, "Lock").await?;
        emit_lock(conn, &self.login.id(), true).await
    }

    #[zbus(name = "Unlock")]
    async fn unlock_method(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<()> {
        authorize_owner(conn, &header, self.uid, "Unlock").await?;
        emit_lock(conn, &self.login.id(), false).await
    }

    async fn activate(&self) -> fdo::Result<()> {
        Ok(())
    }

    async fn set_idle_hint(&self, _idle: bool) -> fdo::Result<()> {
        Ok(())
    }

    async fn set_locked_hint(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        locked: bool,
    ) -> fdo::Result<()> {
        authorize_owner(conn, &header, self.uid, "SetLockedHint").await?;
        self.locked.store(locked, Ordering::SeqCst);
        Ok(())
    }

    /// What starts a desktop in the login says so here (on Linux the type
    /// comes from `XDG_SESSION_TYPE` at login, through `pam_systemd`).
    /// Clients decide by it: COSMIC's lock button skips `tty` sessions.
    /// Allowed to the session's user and root; forgotten with the login.
    async fn set_type(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        r#type: String,
    ) -> fdo::Result<()> {
        authorize_owner(conn, &header, self.uid, "SetType").await?;
        let Some(kind) = SESSION_TYPES.iter().find(|k| **k == r#type) else {
            return Err(fdo::Error::InvalidArgs(
                format!("unknown session type {type:?}", type = r#type),
            ));
        };
        *self.kind.lock().unwrap_or_else(|e| e.into_inner()) = kind;
        info!("session {} is now of type {kind}", self.login.id());
        self.type_changed(&emitter).await.ok();
        Ok(())
    }

    async fn set_brightness(
        &self,
        _subsystem: String,
        _name: String,
        _brightness: u32,
    ) -> fdo::Result<()> {
        Err(not_supported("SetBrightness"))
    }

    async fn terminate(&self) -> fdo::Result<()> {
        Err(not_supported("Terminate"))
    }

    async fn kill(&self, _whom: String, _signal: i32) -> fdo::Result<()> {
        Err(not_supported("Kill"))
    }

    #[zbus(signal)]
    async fn lock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn unlock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(property)]
    fn id(&self) -> String {
        self.login.id()
    }

    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (self.uid, path(&user_path(self.uid)))
    }

    #[zbus(property)]
    fn name(&self) -> String {
        self.login.user.clone()
    }

    #[zbus(property)]
    fn timestamp(&self) -> u64 {
        self.login.since_usec
    }

    #[zbus(property)]
    fn timestamp_monotonic(&self) -> u64 {
        0
    }

    #[zbus(property, name = "VTNr")]
    fn vtnr(&self) -> u32 {
        self.login
            .line
            .strip_prefix("vt/")
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }

    #[zbus(property)]
    fn seat(&self) -> (String, OwnedObjectPath) {
        if self.login.is_local() {
            (SEAT_ID.to_owned(), path(SEAT_PATH))
        } else {
            (String::new(), path("/"))
        }
    }

    #[zbus(property, name = "TTY")]
    fn tty(&self) -> String {
        self.login.line.clone()
    }

    #[zbus(property)]
    fn display(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn remote(&self) -> bool {
        !self.login.is_local()
    }

    #[zbus(property)]
    fn remote_host(&self) -> String {
        self.login.host.clone()
    }

    #[zbus(property)]
    fn remote_user(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn service(&self) -> String {
        "login".to_owned()
    }

    #[zbus(property)]
    fn desktop(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn scope(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn leader(&self) -> u32 {
        self.login.leader
    }

    #[zbus(property)]
    fn audit(&self) -> u32 {
        0
    }

    /// A login is a terminal session until whatever starts a desktop in it
    /// says otherwise with `SetType`.
    #[zbus(property, name = "Type")]
    fn type_(&self) -> String {
        (*self.kind.lock().unwrap_or_else(|e| e.into_inner())).to_owned()
    }

    #[zbus(property)]
    fn class(&self) -> String {
        "user".to_owned()
    }

    #[zbus(property)]
    fn active(&self) -> bool {
        self.login.is_local()
    }

    #[zbus(property)]
    fn state(&self) -> String {
        if self.login.is_local() {
            "active"
        } else {
            "online"
        }
        .to_owned()
    }

    #[zbus(property)]
    fn idle_hint(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn idle_since_hint(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn idle_since_hint_monotonic(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }
}

struct User {
    uid: u32,
    shared: Shared,
}

#[interface(name = "org.freedesktop.login1.User")]
impl User {
    #[zbus(property, name = "UID")]
    fn uid(&self) -> u32 {
        self.uid
    }

    #[zbus(property, name = "GID")]
    fn gid(&self) -> u32 {
        passwd(self.uid).map_or(u32::MAX, |p| p.gid)
    }

    #[zbus(property)]
    fn name(&self) -> String {
        passwd(self.uid).map(|p| p.name).unwrap_or_default()
    }

    #[zbus(property)]
    fn timestamp(&self) -> u64 {
        let name = self.name();
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        reg.sessions
            .values()
            .filter(|l| l.user == name)
            .map(|l| l.since_usec)
            .min()
            .unwrap_or(0)
    }

    #[zbus(property)]
    fn timestamp_monotonic(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn runtime_path(&self) -> String {
        format!("{RUNTIME_DIR_PREFIX}{}", self.uid)
    }

    #[zbus(property)]
    fn service(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn slice(&self) -> String {
        String::new()
    }

    /// The user's "display" session: a local one if there is one.
    #[zbus(property)]
    fn display(&self) -> (String, OwnedObjectPath) {
        let name = self.name();
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let mine = || reg.sessions.values().filter(|l| l.user == name);
        match mine().find(|l| l.is_local()).or_else(|| mine().next()) {
            Some(l) => (l.id(), path(&session_path(&l.id()))),
            None => (String::new(), path("/")),
        }
    }

    #[zbus(property)]
    fn state(&self) -> String {
        let name = self.name();
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let local = reg
            .sessions
            .values()
            .any(|l| l.user == name && l.is_local());
        if local { "active" } else { "online" }.to_owned()
    }

    #[zbus(property)]
    fn sessions(&self) -> Vec<(String, OwnedObjectPath)> {
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        sessions_of(&reg, Some(self.uid))
    }

    #[zbus(property)]
    fn idle_hint(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn idle_since_hint(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn idle_since_hint_monotonic(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn linger(&self) -> bool {
        false
    }
}

/// `/org/freedesktop/login1/session/auto`: the session of whoever asks.
/// Clients read their own session's properties here (cosmic-osd takes `Id`
/// to register as polkit's agent). Methods and signals are on the session's
/// real object, which `Manager.GetSession` gives for the `Id`.
struct AutoSession;

impl AutoSession {
    async fn login(&self, conn: &Connection, header: Option<Header<'_>>) -> fdo::Result<Login> {
        let header = header.ok_or_else(|| fdo::Error::Failed("caller unknown".into()))?;
        let pid = caller_pid(conn, &header).await?;
        // Read the logins directly: `refresh` adds objects to the object
        // server, which is locked while a property is being read.
        let user = uid_of(pid)
            .and_then(passwd)
            .map(|p| p.name)
            .unwrap_or_default();
        login_of(&read_logins(), &ancestors(pid), &user)
            .cloned()
            .ok_or_else(|| {
                fdo::Error::Failed(format!("PID {pid} does not belong to any known session"))
            })
    }
}

#[interface(name = "org.freedesktop.login1.Session")]
impl AutoSession {
    #[zbus(property)]
    async fn id(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<String> {
        Ok(self.login(conn, header).await?.id())
    }

    #[zbus(property)]
    async fn name(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<String> {
        Ok(self.login(conn, header).await?.user)
    }

    #[zbus(property)]
    async fn user(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<(u32, OwnedObjectPath)> {
        let login = self.login(conn, header).await?;
        let uid = uid_by_name(&login.user).unwrap_or(u32::MAX);
        Ok((uid, path(&user_path(uid))))
    }

    #[zbus(property)]
    async fn remote(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<bool> {
        Ok(!self.login(conn, header).await?.is_local())
    }

    #[zbus(property)]
    async fn active(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> fdo::Result<bool> {
        Ok(self.login(conn, header).await?.is_local())
    }
}

/// ConsoleKit's manager, as far as polkit's session monitor calls it.
struct ConsoleKit {
    shared: Shared,
}

#[interface(name = "org.freedesktop.ConsoleKit.Manager")]
impl ConsoleKit {
    /// The session a process is in. The reply's last path element is the
    /// session's id. The database is written before the reply, so polkit
    /// finds the session there.
    async fn get_session_for_unix_process(
        &self,
        #[zbus(connection)] conn: &Connection,
        pid: u32,
    ) -> fdo::Result<OwnedObjectPath> {
        let _ = refresh(conn, &self.shared).await;
        match login_of_pid(&self.shared, pid) {
            Some(login) => Ok(path(&ck_session_path(&login.id()))),
            None => Err(fdo::Error::Failed(format!(
                "PID {pid} does not belong to any known session"
            ))),
        }
    }
}

struct Seat {
    shared: Shared,
}

#[interface(name = "org.freedesktop.login1.Seat")]
impl Seat {
    async fn activate_session(&self, _session_id: String) -> fdo::Result<()> {
        Ok(())
    }

    async fn switch_to(&self, _vtnr: u32) -> fdo::Result<()> {
        Err(not_supported("SwitchTo"))
    }

    async fn terminate(&self) -> fdo::Result<()> {
        Err(not_supported("Terminate"))
    }

    #[zbus(property)]
    fn id(&self) -> String {
        SEAT_ID.to_owned()
    }

    /// The local session, if there is one.
    #[zbus(property)]
    fn active_session(&self) -> (String, OwnedObjectPath) {
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        sessions_of(&reg, None)
            .into_iter()
            .next()
            .unwrap_or_else(|| (String::new(), path("/")))
    }

    #[zbus(property, name = "CanTTY")]
    fn can_tty(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn can_graphical(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn sessions(&self) -> Vec<(String, OwnedObjectPath)> {
        let reg = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        sessions_of(&reg, None)
    }

    #[zbus(property)]
    fn idle_hint(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn idle_since_hint(&self) -> u64 {
        0
    }

    #[zbus(property)]
    fn idle_since_hint_monotonic(&self) -> u64 {
        0
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    noctos_service::open_log(c"noctos-logind");
    let shared: Shared = Arc::new(StdMutex::new(Registry::default()));
    let manager = Manager {
        shared: shared.clone(),
        shutting_down: AtomicBool::new(false),
    };
    let seat = Seat {
        shared: shared.clone(),
    };
    // The bus name is taken last. The bus holds the request that started
    // this service until the name has an owner; by then every login has
    // its objects. Taking the name first lets that request arrive before
    // they exist.
    let built = zbus::connection::Builder::system()
        .serve_at(MANAGER_PATH, manager)
        .serve_at(SEAT_PATH, seat)
        .serve_at("/org/freedesktop/login1/session/auto", AutoSession)
        .serve_at(
            CK_MANAGER_PATH,
            ConsoleKit {
                shared: shared.clone(),
            },
        )
        .build()
        .await;
    let connection = match built {
        Ok(c) => c,
        Err(e) => {
            log!("cannot connect to the system bus: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if let Err(e) = refresh(&connection, &shared).await {
        log!("reading the logins failed: {e}");
    }
    for name in [BUS_NAME, CK_BUS_NAME] {
        if let Err(e) = connection.request_name(name).await {
            log!("cannot take the name {name} on the system bus: {e}");
            return std::process::ExitCode::FAILURE;
        }
    }
    info!("serving {BUS_NAME} and {CK_BUS_NAME}");
    // Stays: clients wait for this service's signals.
    std::future::pending::<()>().await;
    std::process::ExitCode::SUCCESS
}
