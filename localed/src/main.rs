// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! `noctos-localed`: the `org.freedesktop.locale1` service for NoctOS.
//!
//! Started on demand by the system bus (as root) and gone again after 30
//! seconds without callers, like systemd-localed. The system locale is the
//! `LANG=` and `LC_*=` lines of `/etc/default/init`; a change is written
//! there and reaches new processes at the next boot, and new desktop sessions
//! at the next login (the session start reads the file). Keyboard settings
//! are not kept here: the console's are `kbd(1)`'s, the desktop's its own.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use localed::{
    assignment, locale_from_init, rewrite_locale, valid_locale_name, ACCEPTED_ONLY, INIT_DEFAULTS,
    LOCALE_DIR, STORED,
};
use noctos_service::Activity;
use tokio::sync::Mutex;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface, Connection};

const BUS_NAME: &str = "org.freedesktop.locale1";
const OBJECT_PATH: &str = "/org/freedesktop/locale1";
/// The illumos authorisation that allows changing the system locale. illumos
/// has none for it; until NoctOS defines its own, the right to take the
/// machine into maintenance mode stands for "administers this machine".
/// Root may always.
const AUTH_LOCALE: &str = "solaris.system.maintenance";
const IDLE_EXIT: Duration = Duration::from_secs(30);

/// A change, a refusal or a failure: `daemon.notice`.
macro_rules! log {
    ($($arg:tt)*) => { noctos_service::log(true, &format!($($arg)*)) };
}

/// Routine progress: `daemon.info`.
macro_rules! info {
    ($($arg:tt)*) => { noctos_service::log(false, &format!($($arg)*)) };
}

/// The configured locale, empty if the file cannot be read.
fn current() -> Vec<String> {
    fs::read_to_string(INIT_DEFAULTS)
        .map(|text| locale_from_init(&text))
        .unwrap_or_default()
}

/// Whether the system has the locale `name`.
fn installed(name: &str) -> bool {
    matches!(name, "C" | "POSIX") || Path::new(LOCALE_DIR).join(name).is_dir()
}

/// Write the locale into `/etc/default/init` (following a symbolic link to
/// the file). Returns whether the file changed.
fn write_locale(settings: &[(&str, &str)]) -> io::Result<bool> {
    let path = fs::canonicalize(INIT_DEFAULTS)?;
    let old = fs::read_to_string(&path)?;
    let new = rewrite_locale(&old, settings);
    if new == old {
        return Ok(false);
    }
    noctos_service::replace_file(&path, &new)?;
    Ok(true)
}

struct Locale {
    activity: Arc<Activity>,
    /// Serialises changes.
    changes: Mutex<()>,
}

impl Locale {
    fn no_keyboard() -> fdo::Error {
        fdo::Error::NotSupported("NoctOS keeps no keyboard settings in locale1".to_owned())
    }
}

#[interface(name = "org.freedesktop.locale1")]
impl Locale {
    /// Replace the system locale. Each entry is `VARIABLE=locale`; variables
    /// that are not named are unset, as with systemd-localed.
    async fn set_locale(
        &self,
        locale: Vec<String>,
        _interactive: bool,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        let _busy = self.activity.busy();
        noctos_service::authorize(conn, &header, "SetLocale", AUTH_LOCALE).await?;

        let mut settings: Vec<(&str, &str)> = Vec::new();
        for entry in &locale {
            let Some((var, value)) = assignment(entry) else {
                return Err(fdo::Error::InvalidArgs(format!(
                    "'{entry}' is not of the form VARIABLE=locale"
                )));
            };
            if ACCEPTED_ONLY.contains(&var) {
                continue;
            }
            if !STORED.contains(&var) {
                return Err(fdo::Error::InvalidArgs(format!(
                    "'{var}' is not a locale variable"
                )));
            }
            if value.is_empty() {
                continue;
            }
            if !valid_locale_name(value) || !installed(value) {
                return Err(fdo::Error::InvalidArgs(format!(
                    "the locale '{value}' is not installed"
                )));
            }
            // The last entry for a variable counts.
            settings.retain(|(v, _)| *v != var);
            settings.push((var, value));
        }

        let _change = self.changes.lock().await;
        match write_locale(&settings) {
            Ok(false) => Ok(()),
            Ok(true) => {
                let now = current();
                log!(
                    "system locale set to {}",
                    if now.is_empty() {
                        "nothing (the C locale)".to_owned()
                    } else {
                        now.join(" ")
                    }
                );
                let _ = self.locale_changed(&emitter).await;
                Ok(())
            }
            Err(e) => {
                log!("{INIT_DEFAULTS}: {e}");
                Err(fdo::Error::Failed(format!("{INIT_DEFAULTS}: {e}")))
            }
        }
    }

    #[zbus(name = "SetVConsoleKeyboard")]
    async fn set_vconsole_keyboard(
        &self,
        _keymap: &str,
        _keymap_toggle: &str,
        _convert: bool,
        _interactive: bool,
    ) -> fdo::Result<()> {
        Err(Self::no_keyboard())
    }

    #[zbus(name = "SetX11Keyboard")]
    async fn set_x11_keyboard(
        &self,
        _layout: &str,
        _model: &str,
        _variant: &str,
        _options: &str,
        _convert: bool,
        _interactive: bool,
    ) -> fdo::Result<()> {
        Err(Self::no_keyboard())
    }

    /// The configured locale as `VARIABLE=locale` entries; empty when none is
    /// set (everything then runs in the C locale).
    #[zbus(property)]
    fn locale(&self) -> Vec<String> {
        self.activity.touch();
        current()
    }

    #[zbus(property(emits_changed_signal = "const"), name = "X11Layout")]
    fn x11_layout(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"), name = "X11Model")]
    fn x11_model(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"), name = "X11Variant")]
    fn x11_variant(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"), name = "X11Options")]
    fn x11_options(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(property(emits_changed_signal = "const"), name = "VConsoleKeymap")]
    fn vconsole_keymap(&self) -> String {
        self.activity.touch();
        String::new()
    }

    #[zbus(
        property(emits_changed_signal = "const"),
        name = "VConsoleKeymapToggle"
    )]
    fn vconsole_keymap_toggle(&self) -> String {
        self.activity.touch();
        String::new()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    noctos_service::open_log(c"noctos-localed");
    let activity = Arc::new(Activity::new(IDLE_EXIT));
    let service = Locale {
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
