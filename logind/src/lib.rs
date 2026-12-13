// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! The parts of `noctos-logind` that are plain logic, kept apart from the
//! bus and from the system so that they can be tested anywhere.

/// Bus name and root object of logind's interface.
pub const BUS_NAME: &str = "org.freedesktop.login1";
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";
/// The one seat: the machine's console.
pub const SEAT_ID: &str = "seat0";
pub const SEAT_PATH: &str = "/org/freedesktop/login1/seat/seat0";

/// One login, as the system's `utmpx` database records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    /// The login's process id (`ut_pid`): the session's leader.
    pub leader: u32,
    pub user: String,
    /// The terminal line (`ut_line`): `console`, `vt/2`, `pts/3` …
    pub line: String,
    /// The remote host of a network login, empty for a local one.
    pub host: String,
    /// Login time, microseconds since the epoch.
    pub since_usec: u64,
}

impl Login {
    /// The session's id. logind's ids are opaque strings; the leader's
    /// process id is unique among the logins that exist at one time.
    pub fn id(&self) -> String {
        self.leader.to_string()
    }

    /// Whether this is a login at the machine itself (console or a virtual
    /// terminal), as opposed to one over the network. illumos's own
    /// `logindevperm` code draws the same line (`is_login_user()`).
    pub fn is_local(&self) -> bool {
        self.line == "console" || self.line.starts_with("vt")
    }
}

/// The object path of a session. Ids are decimal numbers, which D-Bus allows
/// in a path element; logind itself would write `_3` + the rest for a leading
/// digit, but clients take the path from the manager, never build it.
pub fn session_path(id: &str) -> String {
    format!("/org/freedesktop/login1/session/_{id}")
}

/// The object path of a user.
pub fn user_path(uid: u32) -> String {
    format!("/org/freedesktop/login1/user/_{uid}")
}

/// What `/proc/<pid>/psinfo` says about a process, as far as needed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PsInfo {
    pub pid: u32,
    pub ppid: u32,
    pub sid: u32,
    pub uid: u32,
}

/// Read the head of illumos's `psinfo_t` (`<sys/procfs.h>`): `int pr_flag`,
/// `int pr_nlwp`, `pid_t pr_pid`, `pid_t pr_ppid`, `pid_t pr_pgid`,
/// `pid_t pr_sid`, `uid_t pr_uid`, all 32-bit, in that order.
pub fn parse_psinfo(bytes: &[u8]) -> Option<PsInfo> {
    let word = |i: usize| -> Option<u32> {
        let b = bytes.get(i * 4..i * 4 + 4)?;
        Some(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    Some(PsInfo {
        pid: word(2)?,
        ppid: word(3)?,
        sid: word(5)?,
        uid: word(6)?,
    })
}

/// Which login a process belongs to: the nearest ancestor (or the process
/// itself) that is a login's leader. `ancestors` is the process and its
/// parents, nearest first. If none is a leader (a daemonised program), fall
/// back to the user's local login when there is exactly one.
pub fn login_of<'a>(logins: &'a [Login], ancestors: &[u32], user: &str) -> Option<&'a Login> {
    for pid in ancestors {
        if let Some(login) = logins.iter().find(|l| l.leader == *pid) {
            return Some(login);
        }
    }
    let mut mine = logins.iter().filter(|l| l.user == user && l.is_local());
    match (mine.next(), mine.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// The bus name, manager object and interface of ConsoleKit, of which this
/// service answers the one call polkit's ConsoleKit session monitor makes.
pub const CK_BUS_NAME: &str = "org.freedesktop.ConsoleKit";
pub const CK_MANAGER_PATH: &str = "/org/freedesktop/ConsoleKit/Manager";
/// ConsoleKit's session database, which polkit reads.
pub const CK_DATABASE_DIR: &str = "/var/run/ConsoleKit";
pub const CK_DATABASE: &str = "/var/run/ConsoleKit/database";

/// The object path ConsoleKit's manager gives for a session. Its last
/// element is the session's id (polkit, as NoctOS builds it, takes that
/// element as the id, so it equals login1's `Id`).
pub fn ck_session_path(id: &str) -> String {
    format!("/org/freedesktop/ConsoleKit/session/{id}")
}

/// ConsoleKit's session database as polkit reads it: a key file with one
/// group per session holding `uid`, `is_local` and `is_active`. `sessions`
/// is (id, uid, local). There is one seat and no terminal switching, so a
/// local session is the active one; a network login is neither.
pub fn ck_database(sessions: &[(String, u32, bool)]) -> String {
    let mut out = String::from("# Written by noctos-logind for polkit; do not edit.\n");
    for (id, uid, local) in sessions {
        out.push_str(&format!(
            "\n[Session {id}]\nuid={uid}\nis_local={local}\nis_active={local}\n"
        ));
    }
    out
}

/// logind's answer to a `Can…` question for something we can do: `yes` when
/// the caller may, `no` when not. (`challenge` would need a prompt agent.)
pub fn can_answer(authorized: bool) -> &'static str {
    if authorized {
        "yes"
    } else {
        "no"
    }
}

/// logind's answer for something this system cannot do at all.
pub const NOT_AVAILABLE: &str = "na";

#[cfg(test)]
mod tests {
    use super::*;

    fn login(leader: u32, user: &str, line: &str) -> Login {
        Login {
            leader,
            user: user.to_owned(),
            line: line.to_owned(),
            host: String::new(),
            since_usec: 0,
        }
    }

    #[test]
    fn local_lines() {
        assert!(login(1, "a", "console").is_local());
        assert!(login(1, "a", "vt/2").is_local());
        assert!(!login(1, "a", "pts/3").is_local());
    }

    #[test]
    fn paths() {
        assert_eq!(
            session_path("1234"),
            "/org/freedesktop/login1/session/_1234"
        );
        assert_eq!(user_path(100), "/org/freedesktop/login1/user/_100");
        assert_eq!(login(77, "a", "console").id(), "77");
    }

    #[test]
    fn psinfo_head() {
        let mut bytes = Vec::new();
        for v in [0u32, 4, 101, 100, 101, 99, 1000, 1000] {
            bytes.extend_from_slice(&v.to_ne_bytes());
        }
        assert_eq!(
            parse_psinfo(&bytes),
            Some(PsInfo {
                pid: 101,
                ppid: 100,
                sid: 99,
                uid: 1000
            })
        );
        assert_eq!(parse_psinfo(&bytes[..20]), None);
    }

    #[test]
    fn login_by_ancestor() {
        let logins = [login(100, "saga", "console"), login(200, "saga", "pts/2")];
        // A desktop program: its chain of parents reaches the console login.
        assert_eq!(
            login_of(&logins, &[350, 300, 100, 1], "saga"),
            Some(&logins[0])
        );
        // A program started from the ssh login.
        assert_eq!(
            login_of(&logins, &[400, 200, 90, 1], "saga"),
            Some(&logins[1])
        );
        // A daemonised program of the same user: the one local login.
        assert_eq!(login_of(&logins, &[500, 1], "saga"), Some(&logins[0]));
        // Somebody else's daemon: no session.
        assert_eq!(login_of(&logins, &[600, 1], "other"), None);
    }

    #[test]
    fn two_local_logins_are_ambiguous() {
        let logins = [login(100, "saga", "console"), login(110, "saga", "vt/2")];
        assert_eq!(login_of(&logins, &[500, 1], "saga"), None);
    }

    #[test]
    fn can_answers() {
        assert_eq!(can_answer(true), "yes");
        assert_eq!(can_answer(false), "no");
    }

    #[test]
    fn consolekit_database() {
        assert_eq!(
            ck_session_path("1234"),
            "/org/freedesktop/ConsoleKit/session/1234"
        );
        let db = ck_database(&[("1234".into(), 100, true), ("77".into(), 101, false)]);
        assert!(db.contains("\n[Session 1234]\nuid=100\nis_local=true\nis_active=true\n"));
        assert!(db.contains("\n[Session 77]\nuid=101\nis_local=false\nis_active=false\n"));
        assert_eq!(ck_database(&[]).lines().count(), 1);
    }
}
