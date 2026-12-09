// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `noctos-hostnamed`: the `org.freedesktop.hostname1` service for NoctOS.
//!
//! Started on demand by the system bus (as root) and gone again after 30
//! seconds without callers, like systemd-hostnamed. It answers from what
//! illumos has: `/etc/nodename` (the name `svc:/system/identity:node` sets at
//! boot), `uname(2)`, `/etc/os-release` and `smbios(8)`; a rename writes
//! `/etc/nodename`, sets the running name and keeps the loopback lines of
//! `/etc/inet/hosts` in step. Who may rename is answered by RBAC.

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hostnamed::{
    nodename_from, os_release_value, rename_in_hosts, smbios_field, valid_hostname, HOSTS,
    NODENAME, OS_RELEASE,
};
use noctos_service::Activity;
use tokio::process::Command;
use tokio::sync::Mutex;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface, Connection};

const BUS_NAME: &str = "org.freedesktop.hostname1";
const OBJECT_PATH: &str = "/org/freedesktop/hostname1";
/// The illumos authorisation that allows renaming the machine. illumos has
/// none for the host name itself; until NoctOS defines its own, the right to
/// take the machine into maintenance mode stands for "administers this
/// machine". Root may always.
const AUTH_HOSTNAME: &str = "solaris.system.maintenance";
const IDLE_EXIT: Duration = Duration::from_secs(30);
const SMBIOS: &str = "/usr/sbin/smbios";

/// A change, a refusal or a failure: `daemon.notice`.
macro_rules! log {
    ($($arg:tt)*) => { noctos_service::log(true, &format!($($arg)*)) };
}

/// Routine progress: `daemon.info`.
macro_rules! info {
    ($($arg:tt)*) => { noctos_service::log(false, &format!($($arg)*)) };
}

/// What `uname(2)` reports.
struct Uname {
    sysname: String,
    nodename: String,
    release: String,
    version: String,
}

fn uname() -> Uname {
    fn text(field: &[libc::c_char]) -> String {
        // SAFETY: `uname` fills each field with a NUL-terminated string.
        unsafe { CStr::from_ptr(field.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }
    // SAFETY: a zeroed `utsname` is valid, and `uname` only writes into it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a valid `utsname`.
    unsafe { libc::uname(&mut uts) };
    Uname {
        sysname: text(&uts.sysname),
        nodename: text(&uts.nodename),
        release: text(&uts.release),
        version: text(&uts.version),
    }
}

/// Set the running host name (`sethostname(3C)`).
fn set_running_name(name: &str) -> io::Result<()> {
    // SAFETY: the pointer is valid for `name.len()` bytes.
    let rc = unsafe { libc::sethostname(name.as_ptr().cast(), name.len() as _) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The name kept for the next boot, if `/etc/nodename` has one.
fn static_name() -> Option<String> {
    fs::read_to_string(NODENAME)
        .ok()
        .and_then(|text| nodename_from(&text))
}

fn os_release(key: &str) -> String {
    fs::read_to_string(OS_RELEASE)
        .ok()
        .and_then(|text| os_release_value(&text, key))
        .unwrap_or_default()
}

/// A field of the machine's SMBIOS system record, empty if there is none.
async fn smbios_system(field: &str) -> String {
    let output = Command::new(SMBIOS)
        .args(["-t", "SMB_TYPE_SYSTEM"])
        .output()
        .await;
    match output {
        Ok(out) if out.status.success() => {
            smbios_field(&String::from_utf8_lossy(&out.stdout), field).unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Replace `path` with `contents`, keeping its owner and mode; the file never
/// exists half-written. A missing file is created as root's, mode 0644.
fn replace_file(path: &Path, contents: &str) -> io::Result<()> {
    let meta = fs::metadata(path).ok();
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.hostnamed"));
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

fn failed(what: &str, e: io::Error) -> fdo::Error {
    log!("{what}: {e}");
    fdo::Error::Failed(format!("{what}: {e}"))
}

struct Hostname {
    activity: Arc<Activity>,
    /// Serialises the methods that change something.
    changes: Mutex<()>,
}

impl Hostname {
    fn checked(name: &str) -> fdo::Result<()> {
        if valid_hostname(name) {
            Ok(())
        } else {
            Err(fdo::Error::InvalidArgs(format!(
                "'{name}' is not a valid host name"
            )))
        }
    }

    fn not_kept(what: &str) -> fdo::Error {
        fdo::Error::NotSupported(format!("NoctOS keeps no {what}"))
    }
}

#[interface(name = "org.freedesktop.hostname1")]
impl Hostname {
    /// Set the running name only; the next boot uses `/etc/nodename` again.
    async fn set_hostname(
        &self,
        name: &str,
        _interactive: bool,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        noctos_service::authorize(conn, &header, "SetHostname", AUTH_HOSTNAME).await?;
        Self::checked(name)?;
        let _change = self.changes.lock().await;
        if uname().nodename == name {
            return Ok(());
        }
        set_running_name(name).map_err(|e| failed("sethostname", e))?;
        log!("running host name set to {name}");
        let _ = self.hostname_changed(&emitter).await;
        Ok(())
    }

    /// Rename the machine: `/etc/nodename`, the loopback lines of the hosts
    /// file, and the running name.
    async fn set_static_hostname(
        &self,
        name: &str,
        _interactive: bool,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        noctos_service::authorize(conn, &header, "SetStaticHostname", AUTH_HOSTNAME).await?;
        Self::checked(name)?;
        let _change = self.changes.lock().await;
        let old_static = static_name();
        let old_running = uname().nodename;
        if old_static.as_deref() == Some(name) && old_running == name {
            return Ok(());
        }

        replace_file(Path::new(NODENAME), &format!("{name}\n")).map_err(|e| failed(NODENAME, e))?;

        // The hosts file names the machine on its loopback lines; without the
        // new name there the machine cannot resolve itself. Both the name it
        // was configured with and the one it was running under are replaced.
        // A failure here is reported in the log but does not undo the rename.
        match fs::read_to_string(HOSTS) {
            Ok(hosts) => {
                let mut text = hosts.clone();
                for old in [old_static.as_deref(), Some(old_running.as_str())]
                    .into_iter()
                    .flatten()
                {
                    if let Some(new) = rename_in_hosts(&text, old, name) {
                        text = new;
                    }
                }
                if text != hosts {
                    match fs::canonicalize(HOSTS).and_then(|p| replace_file(&p, &text)) {
                        Ok(()) => info!("{HOSTS} updated for {name}"),
                        Err(e) => log!("{HOSTS} not updated for {name}: {e}"),
                    }
                } else {
                    info!("{HOSTS} does not name the machine; left as it is");
                }
            }
            Err(e) => log!("{HOSTS} not read: {e}"),
        }

        set_running_name(name).map_err(|e| failed("sethostname", e))?;
        log!(
            "host name changed from {} to {name}",
            old_static.as_deref().unwrap_or(&old_running)
        );
        let _ = self.hostname_changed(&emitter).await;
        let _ = self.static_hostname_changed(&emitter).await;
        Ok(())
    }

    async fn set_pretty_hostname(&self, _name: &str, _interactive: bool) -> fdo::Result<()> {
        Err(Self::not_kept("descriptive host name"))
    }

    async fn set_icon_name(&self, _icon: &str, _interactive: bool) -> fdo::Result<()> {
        Err(Self::not_kept("icon name"))
    }

    async fn set_chassis(&self, _chassis: &str, _interactive: bool) -> fdo::Result<()> {
        Err(Self::not_kept("chassis type"))
    }

    async fn set_deployment(&self, _deployment: &str, _interactive: bool) -> fdo::Result<()> {
        Err(Self::not_kept("deployment"))
    }

    async fn set_location(&self, _location: &str, _interactive: bool) -> fdo::Result<()> {
        Err(Self::not_kept("location"))
    }

    /// The running name.
    #[zbus(property)]
    fn hostname(&self) -> String {
        self.activity.touch();
        uname().nodename
    }

    /// The name for the next boot (`/etc/nodename`); empty if none is set.
    #[zbus(property)]
    fn static_hostname(&self) -> String {
        self.activity.touch();
        static_name().unwrap_or_default()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn pretty_hostname(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn icon_name(&self) -> String {
        self.activity.touch();
        "computer".to_owned()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn chassis(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn deployment(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn location(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn kernel_name(&self) -> String {
        self.activity.touch();
        uname().sysname
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn kernel_release(&self) -> String {
        self.activity.touch();
        uname().release
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn kernel_version(&self) -> String {
        self.activity.touch();
        uname().version
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn operating_system_pretty_name(&self) -> String {
        self.activity.touch();
        os_release("PRETTY_NAME")
    }

    #[zbus(
        property(emits_changed_signal = "const"),
        name = "OperatingSystemCPEName"
    )]
    fn operating_system_cpe_name(&self) -> String {
        self.activity.touch();
        os_release("CPE_NAME")
    }

    #[zbus(
        property(emits_changed_signal = "const"),
        name = "OperatingSystemHomeURL"
    )]
    fn operating_system_home_url(&self) -> String {
        self.activity.touch();
        os_release("HOME_URL")
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn hardware_vendor(&self) -> String {
        self.activity.touch();
        smbios_system("Manufacturer").await
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn hardware_model(&self) -> String {
        self.activity.touch();
        smbios_system("Product").await
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    noctos_service::open_log(c"noctos-hostnamed");
    let activity = Arc::new(Activity::new(IDLE_EXIT));
    let service = Hostname {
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
