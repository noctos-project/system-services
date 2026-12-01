// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `noctos-timedated`: the `org.freedesktop.timedate1` service for NoctOS.
//!
//! Started on demand by the system bus (as root, through the bus's launch
//! helper) and gone again after 30 seconds without callers, like
//! systemd-timedated. Instead of systemd it uses what illumos has: the `TZ=`
//! line of `/etc/default/init`, `tzreload`, `rtc`, an NTP service in SMF, and
//! the RBAC authorisation `solaris.system.date` where Linux would ask polkit.

mod illumos;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use timedated::{
    enable_outcome, parse_zone_table, rewrite_tz_line, rtc_zone, rtc_zone_is_local,
    target_time_usec, tz_from_init, valid_zone_name, INIT_DEFAULTS, LOCALTIME, RTC_CONFIG,
    ZONEINFO_DIR, ZONE_TABLE,
};
use tokio::process::Command;
use tokio::sync::Mutex;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface, Connection};

const BUS_NAME: &str = "org.freedesktop.timedate1";
const OBJECT_PATH: &str = "/org/freedesktop/timedate1";
/// The illumos authorisation that allows setting the date and time.
const AUTH_DATE: &str = "solaris.system.date";
const IDLE_EXIT: Duration = Duration::from_secs(30);
/// NTP services we know how to switch, in order of preference.
const NTP_SERVICES: &[&str] = &[
    "svc:/network/chrony:default",
    "svc:/network/ntpsec:default",
    "svc:/network/ntp:default",
];
const SVCS: &str = "/usr/bin/svcs";
const SVCADM: &str = "/usr/sbin/svcadm";
const RTC: &str = "/usr/sbin/rtc";
const TZRELOAD: &str = "/usr/sbin/tzreload";

/// How long `SetNTP(true)` waits for the NTP service to come online.
const NTP_START_WAIT: Duration = Duration::from_secs(10);

/// A change, a refusal or a failure: `daemon.notice`.
macro_rules! log {
    ($($arg:tt)*) => { illumos::log(true, &format!($($arg)*)) };
}

/// Routine progress: `daemon.info`.
macro_rules! info {
    ($($arg:tt)*) => { illumos::log(false, &format!($($arg)*)) };
}

/// When the service was last used, and how many calls are in progress.
struct Activity {
    last: StdMutex<Instant>,
    busy: AtomicUsize,
}

struct Busy<'a>(&'a Activity);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Activity {
    fn new() -> Self {
        Self {
            last: StdMutex::new(Instant::now()),
            busy: AtomicUsize::new(0),
        }
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn busy(&self) -> Busy<'_> {
        self.busy.fetch_add(1, Ordering::SeqCst);
        self.touch();
        Busy(self)
    }

    fn idle(&self) -> bool {
        self.busy.load(Ordering::SeqCst) == 0
            && self
                .last
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed()
                >= IDLE_EXIT
    }
}

struct TimeDate {
    activity: Arc<Activity>,
    /// Serialises the methods that change something.
    changes: Mutex<()>,
}

/// Refuse unless the caller is root or holds `solaris.system.date`.
async fn authorize(conn: &Connection, header: &Header<'_>, action: &str) -> fdo::Result<()> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AccessDenied("caller unknown".into()))?;
    let dbus = fdo::DBusProxy::new(conn).await?;
    let uid = dbus
        .get_connection_unix_user(BusName::Unique(sender.to_owned()))
        .await?;
    if uid == 0 {
        return Ok(());
    }
    let Some(user) = illumos::user_name(uid) else {
        return Err(fdo::Error::AccessDenied(format!(
            "uid {uid} has no user name"
        )));
    };
    if illumos::has_authorization(AUTH_DATE, &user) {
        log!("{action} allowed for {user} ({AUTH_DATE})");
        Ok(())
    } else {
        log!("{action} refused for {user}: no {AUTH_DATE}");
        Err(fdo::Error::AccessDenied(format!(
            "{action} requires the authorization {AUTH_DATE}"
        )))
    }
}

fn now_usec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i64)
}

/// The configured system zone (`TZ=` in `/etc/default/init`), `UTC` if none.
fn current_zone() -> String {
    fs::read_to_string(INIT_DEFAULTS)
        .ok()
        .and_then(|text| tz_from_init(&text))
        .unwrap_or_else(|| "UTC".to_owned())
}

/// Whether the hardware clock keeps local time (`/etc/rtc_config`).
fn rtc_is_local() -> bool {
    fs::read_to_string(RTC_CONFIG)
        .ok()
        .and_then(|text| rtc_zone(&text))
        .is_some_and(|zone| rtc_zone_is_local(&zone))
}

fn zone_file(zone: &str) -> PathBuf {
    Path::new(ZONEINFO_DIR).join(zone)
}

/// The first known NTP service present in SMF, and its state.
async fn ntp_service() -> Option<(&'static str, String)> {
    for fmri in NTP_SERVICES {
        let out = Command::new(SVCS)
            .args(["-H", "-o", "state", fmri])
            .output()
            .await
            .ok()?;
        if out.status.success() {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !state.is_empty() {
                return Some((fmri, state));
            }
        }
    }
    None
}

/// Run a system command, failing with its error output.
async fn run(program: &str, args: &[&str]) -> fdo::Result<()> {
    info!("running {program} {}", args.join(" "));
    let out = Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| fdo::Error::Failed(format!("{program}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(fdo::Error::Failed(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Enable an SMF service and wait until it runs.
///
/// Not `svcadm enable -s`: its own dependency check reports "unsatisfied
/// dependencies" for a service whose manifest excludes a service that is not
/// installed (OmniOS's chrony excludes ntpsec), although `svc.startd` starts it.
/// So enable, then watch the state.
async fn enable_service(fmri: &str) -> fdo::Result<()> {
    run(SVCADM, &["enable", fmri]).await?;
    let deadline = Instant::now() + NTP_START_WAIT;
    let mut state = String::new();
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let out = Command::new(SVCS)
            .args(["-H", "-o", "state", fmri])
            .output()
            .await
            .map_err(|e| fdo::Error::Failed(format!("{SVCS}: {e}")))?;
        state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        match enable_outcome(&state) {
            Some(Ok(())) => return Ok(()),
            Some(Err(state)) => {
                return Err(fdo::Error::Failed(format!(
                    "{fmri} is in {state}; see svcs -x"
                )))
            }
            None => {}
        }
    }
    Err(fdo::Error::Failed(format!(
        "{fmri} did not come online within {} seconds (state: {state})",
        NTP_START_WAIT.as_secs()
    )))
}

/// Replace `path` by `contents` in one step, keeping its owner and mode.
fn replace_file(path: &Path, contents: &str) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.timedated"));
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(meta.mode() & 0o7777)
            .open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Set `TZ=` in `/etc/default/init` (following a symbolic link to the file).
fn write_init_zone(zone: &str) -> io::Result<()> {
    let path = fs::canonicalize(INIT_DEFAULTS)?;
    let old = fs::read_to_string(&path)?;
    let new = rewrite_tz_line(&old, zone);
    if new == old {
        return Ok(());
    }
    replace_file(&path, &new)
}

/// Point `/etc/localtime` at the zone file, replacing it in one step.
fn write_localtime(zone: &str) -> io::Result<()> {
    let target = zone_file(zone);
    if fs::read_link(LOCALTIME).ok().as_deref() == Some(target.as_path()) {
        return Ok(());
    }
    let tmp = Path::new("/etc/.localtime.timedated");
    let _ = fs::remove_file(tmp);
    std::os::unix::fs::symlink(&target, tmp)?;
    fs::rename(tmp, LOCALTIME).inspect_err(|_| {
        let _ = fs::remove_file(tmp);
    })
}

#[interface(name = "org.freedesktop.timedate1")]
impl TimeDate {
    async fn set_time(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        usec_utc: i64,
        relative: bool,
        _interactive: bool,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        authorize(conn, &header, "SetTime").await?;
        let _changes = self.changes.lock().await;
        if let Some((_, state)) = ntp_service().await {
            if state != "disabled" {
                return Err(fdo::Error::Failed(
                    "Automatic time synchronization is enabled".into(),
                ));
            }
        }
        let target = target_time_usec(now_usec(), usec_utc, relative)
            .ok_or_else(|| fdo::Error::InvalidArgs("time out of range".into()))?;
        illumos::set_realtime(target)
            .map_err(|e| fdo::Error::Failed(format!("clock_settime: {e}")))?;
        log!("system time set to {target} us");
        Ok(())
    }

    async fn set_timezone(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        timezone: String,
        _interactive: bool,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        authorize(conn, &header, "SetTimezone").await?;
        let _changes = self.changes.lock().await;
        if !valid_zone_name(&timezone) || !zone_file(&timezone).is_file() {
            return Err(fdo::Error::InvalidArgs(format!(
                "invalid time zone '{timezone}'"
            )));
        }
        let changed = current_zone() != timezone;
        write_init_zone(&timezone)
            .map_err(|e| fdo::Error::Failed(format!("{INIT_DEFAULTS}: {e}")))?;
        write_localtime(&timezone).map_err(|e| fdo::Error::Failed(format!("{LOCALTIME}: {e}")))?;
        if !changed {
            return Ok(());
        }
        log!("time zone set to {timezone}");
        if rtc_is_local() {
            if let Err(e) = run(RTC, &["-z", &timezone]).await {
                log!("{e}");
            }
        }
        if let Err(e) = run(TZRELOAD, &["-a"]).await {
            log!("{e}");
        }
        let _ = self.timezone_changed(&emitter).await;
        Ok(())
    }

    #[zbus(name = "SetLocalRTC")]
    async fn set_local_rtc(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        local_rtc: bool,
        fix_system: bool,
        _interactive: bool,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        authorize(conn, &header, "SetLocalRTC").await?;
        let _changes = self.changes.lock().await;
        if local_rtc == rtc_is_local() {
            return Ok(());
        }
        let zone = if local_rtc {
            current_zone()
        } else {
            "UTC".to_owned()
        };
        run(RTC, &["-z", &zone]).await?;
        if fix_system {
            log!("SetLocalRTC: fix_system is not supported; the system clock is unchanged");
        }
        let _ = self.local_r_t_c_changed(&emitter).await;
        Ok(())
    }

    #[zbus(name = "SetNTP")]
    async fn set_ntp(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        use_ntp: bool,
        _interactive: bool,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        authorize(conn, &header, "SetNTP").await?;
        let _changes = self.changes.lock().await;
        let Some((fmri, state)) = ntp_service().await else {
            return Err(fdo::Error::NotSupported(
                "no NTP service is installed".into(),
            ));
        };
        if use_ntp == (state != "disabled") {
            return Ok(());
        }
        let result = if use_ntp {
            enable_service(fmri).await
        } else {
            run(SVCADM, &["disable", "-s", fmri]).await
        };
        if let Err(e) = &result {
            log!("SetNTP({use_ntp}): {e}");
        }
        // The enabled state may have changed even when the wait failed.
        let _ = self.n_t_p_changed(&emitter).await;
        result?;
        log!("{fmri} {}", if use_ntp { "enabled" } else { "disabled" });
        Ok(())
    }

    async fn list_timezones(&self) -> fdo::Result<Vec<String>> {
        let _busy = self.activity.busy();
        let table = fs::read_to_string(ZONE_TABLE)
            .map_err(|e| fdo::Error::Failed(format!("{ZONE_TABLE}: {e}")))?;
        Ok(parse_zone_table(&table))
    }

    #[zbus(property)]
    fn timezone(&self) -> String {
        self.activity.touch();
        current_zone()
    }

    #[zbus(property, name = "LocalRTC")]
    fn local_rtc(&self) -> bool {
        self.activity.touch();
        rtc_is_local()
    }

    #[zbus(property(emits_changed_signal = "false"), name = "CanNTP")]
    async fn can_ntp(&self) -> bool {
        self.activity.touch();
        ntp_service().await.is_some()
    }

    #[zbus(property, name = "NTP")]
    async fn ntp(&self) -> bool {
        self.activity.touch();
        ntp_service()
            .await
            .is_some_and(|(_, state)| state != "disabled")
    }

    #[zbus(property(emits_changed_signal = "false"), name = "NTPSynchronized")]
    fn ntp_synchronized(&self) -> bool {
        self.activity.touch();
        illumos::clock_synchronized()
    }

    #[zbus(property(emits_changed_signal = "false"), name = "TimeUSec")]
    fn time_usec(&self) -> u64 {
        self.activity.touch();
        now_usec().max(0) as u64
    }

    /// illumos gives no direct read of the hardware clock and keeps it in step
    /// with the system clock, so this is the system time as well.
    #[zbus(property(emits_changed_signal = "false"), name = "RTCTimeUSec")]
    fn rtc_time_usec(&self) -> u64 {
        self.activity.touch();
        now_usec().max(0) as u64
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    illumos::open_log();
    let activity = Arc::new(Activity::new());
    let service = TimeDate {
        activity: Arc::clone(&activity),
        changes: Mutex::new(()),
    };
    let connection = zbus::connection::Builder::system()
        .name(BUS_NAME)
        .serve_at(OBJECT_PATH, service)
        .build()
        .await;
    let _connection = match connection {
        Ok(c) => c,
        Err(e) => {
            log!("cannot serve {BUS_NAME} on the system bus: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    info!("serving {BUS_NAME}");
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if activity.idle() {
            info!("idle, exiting");
            return std::process::ExitCode::SUCCESS;
        }
    }
}
