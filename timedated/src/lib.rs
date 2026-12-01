// This file and its contents are supplied under the terms of the
// Common Development and Distribution License ("CDDL"), version 1.0.
// You may only use this file in accordance with the terms of version
// 1.0 of the CDDL.
//
// A full copy of the text of the CDDL should have accompanied this
// source. A copy of the CDDL is also available via the Internet at
// http://www.illumos.org/license/CDDL.

// Copyright 2026 The NoctOS Project

//! Platform-independent parts of `noctos-timedated`: reading and rewriting
//! the files that hold the system time zone on illumos, and the zone list.
//!
//! On illumos the system time zone is the `TZ=` line of `/etc/default/init`
//! (read by libc's `getsystemTZ()`); the zone files live under
//! `/usr/share/lib/zoneinfo`, and the zone table is `tab/zone_sun.tab`.

use std::collections::BTreeSet;

/// Where illumos keeps the compiled zone files.
pub const ZONEINFO_DIR: &str = "/usr/share/lib/zoneinfo";
/// illumos's zone table (tab-separated; the zone name is the third column).
pub const ZONE_TABLE: &str = "/usr/share/lib/zoneinfo/tab/zone_sun.tab";
/// The file whose `TZ=` line sets the system time zone.
pub const INIT_DEFAULTS: &str = "/etc/default/init";
/// Kept as a symbolic link to the zone file for programs that, like on
/// Linux, look for the system zone there (Rust's `jiff` and `chrono`).
pub const LOCALTIME: &str = "/etc/localtime";
/// Written by `rtc -z`: the zone the hardware clock keeps, if not UTC.
pub const RTC_CONFIG: &str = "/etc/rtc_config";

/// Zone names in a `zone_sun.tab` (or `zone.tab`) table, sorted and without
/// duplicates, with `UTC` added as `timedate1` requires.
pub fn parse_zone_table(text: &str) -> Vec<String> {
    let mut zones: BTreeSet<String> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split('\t').nth(2))
        .map(str::trim)
        .filter(|zone| valid_zone_name(zone))
        .map(str::to_owned)
        .collect();
    zones.insert("UTC".to_owned());
    zones.into_iter().collect()
}

/// A zone name we are willing to turn into a path under the zone directory:
/// relative, no `.` or `..` components, only the characters zone names use.
pub fn valid_zone_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('/')
        && !name.ends_with('/')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
}

/// The value of the first `TZ=` line, as libc's `defread` finds it.
pub fn tz_from_init(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let value = line.trim_start().strip_prefix("TZ=")?;
        let value = value.trim().trim_matches('"').trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// `content` with its first `TZ=` line replaced by `TZ=<zone>`, every other
/// line kept as it was; the line is appended if there is none.
pub fn rewrite_tz_line(content: &str, zone: &str) -> String {
    let mut out = String::with_capacity(content.len() + zone.len() + 4);
    let mut replaced = false;
    for line in content.split_inclusive('\n') {
        if !replaced && line.trim_start().starts_with("TZ=") {
            out.push_str("TZ=");
            out.push_str(zone);
            if line.ends_with('\n') {
                out.push('\n');
            }
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("TZ=");
        out.push_str(zone);
        out.push('\n');
    }
    out
}

/// The zone the hardware clock keeps according to `/etc/rtc_config`
/// (`zone_info=`), if any.
pub fn rtc_zone(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let value = line.trim().strip_prefix("zone_info=")?.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// Whether a zone named in `/etc/rtc_config` means local time (anything but
/// UTC/GMT and their aliases).
pub fn rtc_zone_is_local(zone: &str) -> bool {
    !matches!(
        zone,
        "UTC"
            | "UCT"
            | "GMT"
            | "GMT0"
            | "Etc/UTC"
            | "Etc/UCT"
            | "Etc/GMT"
            | "Etc/GMT0"
            | "Zulu"
            | "Universal"
    )
}

/// Microseconds since the epoch, for `SetTime`: absolute, or relative to `now`.
/// `None` if the result is before the epoch or out of range.
pub fn target_time_usec(now_usec: i64, usec: i64, relative: bool) -> Option<i64> {
    let target = if relative {
        now_usec.checked_add(usec)?
    } else {
        usec
    };
    (target >= 0).then_some(target)
}

/// What an SMF state means while waiting for a service that was just
/// enabled: `Some(Ok(()))` once it runs, `Some(Err(state))` when it cannot
/// start without an administrator, `None` while it is still on its way.
pub fn enable_outcome(state: &str) -> Option<Result<(), String>> {
    // `svcs` marks an instance in transition with a trailing `*`.
    match state.trim_end_matches('*') {
        "online" | "degraded" => Some(Ok(())),
        "maintenance" => Some(Err("maintenance".to_owned())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_table() {
        let table = "# comment\nAD\t+4230+00131\tEurope/Andorra\t-\n\
                     US\t+404251-0740023\tAmerica/New_York\tEastern (most areas)\n\
                     XX\t+0\tAmerica/New_York\t-\nYY\t+0\t../etc/passwd\t-\n";
        assert_eq!(
            parse_zone_table(table),
            vec!["America/New_York", "Europe/Andorra", "UTC"]
        );
    }

    #[test]
    fn zone_names() {
        assert!(valid_zone_name("America/New_York"));
        assert!(valid_zone_name("Etc/GMT+5"));
        assert!(valid_zone_name("UTC"));
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "a/",
            "a b",
            "a;b",
            "./x",
        ] {
            assert!(!valid_zone_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn read_tz() {
        let init = "# comment\nCMASK=022\nTZ=America/New_York\nLC_ALL=C\n";
        assert_eq!(tz_from_init(init).as_deref(), Some("America/New_York"));
        assert_eq!(
            tz_from_init("TZ=\"Europe/Zurich\"\n").as_deref(),
            Some("Europe/Zurich")
        );
        assert_eq!(tz_from_init("CMASK=022\n"), None);
    }

    #[test]
    fn rewrite_tz() {
        let init = "# c\nTZ=America/New_York\nCMASK=022\n";
        assert_eq!(
            rewrite_tz_line(init, "Europe/Zurich"),
            "# c\nTZ=Europe/Zurich\nCMASK=022\n"
        );
        assert_eq!(rewrite_tz_line("CMASK=022", "UTC"), "CMASK=022\nTZ=UTC\n");
        assert_eq!(rewrite_tz_line("", "UTC"), "TZ=UTC\n");
        assert_eq!(rewrite_tz_line("TZ=A\nTZ=B\n", "C"), "TZ=C\nTZ=B\n");
        assert_eq!(rewrite_tz_line("TZ=A", "C"), "TZ=C");
    }

    #[test]
    fn rtc() {
        assert_eq!(
            rtc_zone("zone_info=US/Eastern\nzone_lag=18000\n").as_deref(),
            Some("US/Eastern")
        );
        assert_eq!(rtc_zone("zone_lag=0\n"), None);
        assert!(rtc_zone_is_local("US/Eastern"));
        assert!(!rtc_zone_is_local("UTC"));
        assert!(!rtc_zone_is_local("GMT"));
    }

    #[test]
    fn set_time_target() {
        assert_eq!(target_time_usec(1_000, 500, true), Some(1_500));
        assert_eq!(target_time_usec(1_000, -2_000, true), None);
        assert_eq!(target_time_usec(1_000, 42, false), Some(42));
        assert_eq!(target_time_usec(i64::MAX, 1, true), None);
    }

    #[test]
    fn enable_outcomes() {
        assert_eq!(enable_outcome("online"), Some(Ok(())));
        assert_eq!(enable_outcome("degraded"), Some(Ok(())));
        assert_eq!(enable_outcome("offline*"), None);
        assert_eq!(enable_outcome("offline"), None);
        assert_eq!(enable_outcome("disabled"), None);
        assert_eq!(
            enable_outcome("maintenance"),
            Some(Err("maintenance".to_owned()))
        );
    }
}
